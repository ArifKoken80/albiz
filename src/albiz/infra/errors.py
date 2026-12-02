"""Error hierarchy.

Expected operational failures (permission denied, missing component, timeout)
have dedicated types so callers can convert them into CoverageRecords instead of
crashing or, worse, silently reporting "no findings".
"""


class AlbizError(Exception):
    """Base class for all ALBIZ errors."""


class ConfigError(AlbizError):
    pass


class UnsafePathError(AlbizError):
    pass


class IntegrityError(AlbizError):
    """A bundled file or package failed hash/signature verification."""


class PermissionDeniedError(AlbizError):
    pass


class ComponentUnavailableError(AlbizError):
    """A required host component (e.g. Defender, WMI class) is missing."""


class ProcessExecutionError(AlbizError):
    def __init__(self, message: str, returncode: int | None = None) -> None:
        super().__init__(message)
        self.returncode = returncode


class ProcessTimeoutError(ProcessExecutionError):
    pass


class ScanCancelledError(AlbizError):
    pass
