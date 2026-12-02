"""Enumerations shared across the domain.

Severity and Confidence are deliberately separate axes: a Critical finding with
Low confidence is a lead to investigate, not confirmed malware.
"""

from enum import StrEnum


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]


_SEVERITY_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFORMATIONAL: 0,
}


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class FindingKind(StrEnum):
    """What a finding actually claims."""

    DETECTION = "detection"  # an engine positively identified a threat
    SUSPICIOUS_INDICATOR = "suspicious_indicator"  # anomaly worth review, not a verdict
    MISCONFIGURATION = "misconfiguration"  # observed state differs from expected
    VULNERABILITY = "vulnerability"
    INFORMATIONAL = "informational"


class FindingStatus(StrEnum):
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    REMEDIATED = "remediated"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"


class CoverageState(StrEnum):
    COMPLETED = "completed"
    PARTIAL = "partial"
    SKIPPED = "skipped"
    PERMISSION_DENIED = "permission_denied"
    UNSUPPORTED = "unsupported"
    ERROR = "error"
    NOT_APPLICABLE = "not_applicable"


class AssessmentVerdict(StrEnum):
    """Overall outcome. There is intentionally no 'clean' value."""

    NO_THREAT_DETECTED = "no_threat_detected"
    THREAT_DETECTED = "threat_detected"
    SUSPICIOUS_INDICATORS = "suspicious_indicators"
    SCAN_INCOMPLETE = "scan_incomplete"
    ENGINE_OUTDATED = "engine_outdated"
    SCANNER_UNAVAILABLE = "scanner_unavailable"
    SCAN_ERROR = "scan_error"


class ScanProfileKind(StrEnum):
    QUICK = "quick"
    FULL = "full"
    CUSTOM = "custom"


class TargetRole(StrEnum):
    WORKSTATION = "workstation"
    SERVER = "server"


class ScanMode(StrEnum):
    READ_ONLY = "read_only"
    ASSISTED_REMEDIATION = "assisted_remediation"


class PrivilegeLevel(StrEnum):
    STANDARD = "standard"
    ADMINISTRATOR = "administrator"


class ElevationType(StrEnum):
    """Windows token elevation. LIMITED = administrator account running without elevation."""

    FULL = "full"  # elevated administrator
    LIMITED = "limited"  # admin group member, UAC-filtered token
    DEFAULT = "default"  # standard user, or UAC disabled
    UNKNOWN = "unknown"


class SupportStatus(StrEnum):
    SUPPORTED = "supported"
    ENDING_SOON = "ending_soon"
    OUT_OF_SUPPORT = "out_of_support"
    UNKNOWN = "unknown"


class SessionState(StrEnum):
    PLANNED = "planned"
    AUTHORIZED = "authorized"
    RUNNING = "running"
    CANCELLED = "cancelled"
    COMPLETED = "completed"
    FAILED = "failed"
    INTERRUPTED = "interrupted"


class RemediationState(StrEnum):
    PROPOSED = "proposed"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXECUTED = "executed"
    VERIFIED = "verified"
    FAILED = "failed"
    ROLLED_BACK = "rolled_back"
