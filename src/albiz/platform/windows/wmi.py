"""Minimal read-only WMI access via pywin32 (no PowerShell).

* Connects with ``SWbemLocator.ConnectServer`` (more robust than monikers).
* Initialises COM for the calling thread and releases every COM reference
  before uninitialising, so it is safe to call from worker threads.
* Converts results into plain Python values: tuples -> lists; everything else
  as returned (bool, int, str, None). WMI datetimes stay strings; parse them
  with ``parse_wmi_datetime``.
"""

from __future__ import annotations

import gc
import re
from datetime import UTC, datetime, timedelta

from albiz.infra.errors import ComponentUnavailableError, PermissionDeniedError

WBEM_E_ACCESS_DENIED = -2147217405  # 0x80041003
WBEM_E_INVALID_NAMESPACE = -2147217394  # 0x8004100E
WBEM_E_INVALID_CLASS = -2147217392  # 0x80041010
E_ACCESSDENIED = -2147024891  # 0x80070005

_WMI_DT = re.compile(r"^(\d{14})\.(\d{6})([+-])(\d{3})$")


def _plain(value: object) -> object:
    if isinstance(value, tuple):
        return [_plain(v) for v in value]
    return value


def _hresult(exc: Exception) -> int | None:
    args = getattr(exc, "args", ())
    if args and isinstance(args[0], int):
        code = args[0]
        # DISP_E_EXCEPTION wraps the real WMI code in excepinfo[5]
        if len(args) > 2 and isinstance(args[2], tuple) and len(args[2]) > 5:
            inner = args[2][5]
            if isinstance(inner, int) and inner:
                return inner
        return code
    return None


def query(namespace: str, wql: str) -> list[dict[str, object]]:
    try:
        import pythoncom
        import win32com.client
    except ImportError as exc:
        raise ComponentUnavailableError(f"pywin32 is not available: {exc}") from exc

    pythoncom.CoInitialize()
    try:
        return _query(win32com.client, pythoncom.com_error, namespace, wql)
    finally:
        pythoncom.CoUninitialize()


def _query(
    client: object, com_error: type[Exception], namespace: str, wql: str
) -> list[dict[str, object]]:
    locator = svc = rows = None
    try:
        locator = client.Dispatch("WbemScripting.SWbemLocator")  # type: ignore[attr-defined]
        svc = locator.ConnectServer(".", namespace)
        rows = svc.ExecQuery(wql)
        return [{p.Name: _plain(p.Value) for p in r.Properties_} for r in rows]
    except com_error as exc:
        code = _hresult(exc)
        if code in (WBEM_E_ACCESS_DENIED, E_ACCESSDENIED):
            raise PermissionDeniedError(f"WMI access denied ({namespace})") from exc
        if code in (WBEM_E_INVALID_NAMESPACE, WBEM_E_INVALID_CLASS):
            raise ComponentUnavailableError(
                f"WMI namespace or class not present: {namespace}"
            ) from exc
        raise ComponentUnavailableError(f"WMI query failed ({namespace}): {exc}") from exc
    finally:
        locator = svc = rows = None
        gc.collect()  # release COM wrappers before the apartment is torn down


def parse_wmi_datetime(value: object) -> datetime | None:
    """'20261202032717.000000+000' -> aware UTC datetime. Offset is in minutes."""
    if not isinstance(value, str):
        return None
    m = _WMI_DT.match(value.strip())
    if not m:
        return None
    base = datetime.strptime(m.group(1), "%Y%m%d%H%M%S").replace(
        microsecond=int(m.group(2)), tzinfo=UTC
    )
    offset = timedelta(minutes=int(m.group(4)))
    return base - offset if m.group(3) == "+" else base + offset
