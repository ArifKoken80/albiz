from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from albiz.domain.enums import (
    Confidence,
    CoverageState,
    FindingKind,
    PrivilegeLevel,
    ScanProfileKind,
    SessionState,
    Severity,
    TargetRole,
)
from albiz.domain.models import (
    CoverageRecord,
    Evidence,
    Finding,
    HostInfo,
    ModuleResult,
    PackageFile,
    ScanProfile,
    ScanSession,
    UpdateManifest,
)

NOW = datetime(2026, 12, 2, tzinfo=UTC)


def make_host(role: TargetRole = TargetRole.WORKSTATION) -> HostInfo:
    return HostInfo(
        hostname="TEST-PC",
        os_name="Windows 11 Pro",
        os_version="10.0.26200",
        os_build="26200",
        architecture="AMD64",
        role=role,
        privilege=PrivilegeLevel.STANDARD,
    )


def make_finding(**overrides: object) -> Finding:
    data: dict[str, object] = dict(
        title="Real-time protection disabled",
        description="Defender real-time protection is off.",
        category="defender",
        kind=FindingKind.MISCONFIGURATION,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        detection_source="defender_health",
        affected_resource="Microsoft Defender",
        explanation="Observed RealTimeProtectionEnabled=False",
        recommended_action="Enable real-time protection.",
    )
    data.update(overrides)
    return Finding(**data)  # type: ignore[arg-type]


class TestFinding:
    def test_severity_and_confidence_are_independent(self) -> None:
        f = make_finding(
            kind=FindingKind.DETECTION,
            severity=Severity.CRITICAL,
            confidence=Confidence.LOW,
            evidence_ids=("e1",),
        )
        assert f.severity is Severity.CRITICAL
        assert not f.is_confirmed_threat

    def test_detection_requires_evidence(self) -> None:
        with pytest.raises(ValidationError, match="evidence"):
            make_finding(kind=FindingKind.DETECTION)

    def test_naive_timestamp_rejected(self) -> None:
        with pytest.raises(ValidationError, match="timezone-aware"):
            make_finding(first_seen=datetime(2026, 1, 1))

    def test_last_seen_before_first_seen_rejected(self) -> None:
        with pytest.raises(ValidationError):
            make_finding(first_seen=NOW, last_seen=NOW - timedelta(days=1))

    def test_is_immutable(self) -> None:
        f = make_finding()
        with pytest.raises(ValidationError):
            f.title = "changed"  # type: ignore[misc]

    def test_unknown_field_rejected(self) -> None:
        with pytest.raises(ValidationError):
            make_finding(malware=True)


class TestEvidence:
    def test_hash_normalized_and_validated(self) -> None:
        e = Evidence(source="file:sha256", collector="m", description="d", sha256="A" * 64)
        assert e.sha256 == "a" * 64
        with pytest.raises(ValidationError):
            Evidence(source="s", collector="m", description="d", sha256="xyz")

    def test_dedup_key_stable_across_ids(self) -> None:
        a = Evidence(source="file:sha256", collector="m1", description="x", sha256="b" * 64)
        b = Evidence(source="file:sha256", collector="m2", description="y", sha256="b" * 64)
        assert a.evidence_id != b.evidence_id
        assert a.dedup_key() == b.dedup_key()


class TestCoverage:
    def test_non_completed_requires_reason(self) -> None:
        with pytest.raises(ValidationError, match="requires a reason"):
            CoverageRecord(
                check_id="c", module_id="m", title="t", state=CoverageState.PERMISSION_DENIED
            )

    def test_inspected_cannot_exceed_total(self) -> None:
        with pytest.raises(ValidationError):
            CoverageRecord(
                check_id="c",
                module_id="m",
                title="t",
                state=CoverageState.COMPLETED,
                items_total=1,
                items_inspected=2,
            )


class TestModuleResult:
    def test_must_report_coverage(self) -> None:
        with pytest.raises(ValidationError):
            ModuleResult(module_id="m", started_at=NOW, finished_at=NOW, coverage=())

    def test_finding_must_reference_known_evidence(self) -> None:
        cov = CoverageRecord(check_id="c", module_id="m", title="t", state=CoverageState.COMPLETED)
        f = make_finding(evidence_ids=("missing",))
        with pytest.raises(ValidationError, match="unknown evidence"):
            ModuleResult(
                module_id="m", started_at=NOW, finished_at=NOW, findings=(f,), coverage=(cov,)
            )


class TestSession:
    def _profile(self, role: TargetRole = TargetRole.WORKSTATION, **kw: object) -> ScanProfile:
        return ScanProfile(
            kind=ScanProfileKind.QUICK,
            role=role,
            module_ids=("inventory",),
            **kw,  # type: ignore[arg-type]
        )

    def test_authorization_flow(self) -> None:
        s = ScanSession(host=make_host(), profile=self._profile(), albiz_version="0.1")
        a = s.authorize("analyst")
        assert a.state is SessionState.AUTHORIZED
        assert a.authorized_by == "analyst"
        assert s.state is SessionState.PLANNED  # original untouched
        with pytest.raises(ValueError):
            a.authorize("again")

    def test_blank_operator_rejected(self) -> None:
        s = ScanSession(host=make_host(), profile=self._profile(), albiz_version="0.1")
        with pytest.raises(ValueError):
            s.authorize("  ")

    def test_server_profile_limits_concurrency(self) -> None:
        with pytest.raises(ValidationError, match="server"):
            self._profile(TargetRole.SERVER, max_workers=8)
        assert self._profile(TargetRole.SERVER, max_workers=2).mode.value == "read_only"


class TestUpdateManifest:
    @pytest.mark.parametrize("bad", ["../evil.yar", "/abs.yar", "C:/x.yar", "a/../../b"])
    def test_rejects_unsafe_paths(self, bad: str) -> None:
        with pytest.raises(ValidationError):
            PackageFile(path=bad, sha256="c" * 64, size=1)

    def test_expiry(self) -> None:
        m = UpdateManifest(
            package_name="rules",
            version=3,
            created_at=NOW,
            expires_at=NOW + timedelta(days=30),
            min_albiz_version="0.1.0",
            files=(PackageFile(path="rules/a.yar", sha256="c" * 64, size=10),),
        )
        assert not m.is_expired(NOW)
        assert m.is_expired(NOW + timedelta(days=31))
