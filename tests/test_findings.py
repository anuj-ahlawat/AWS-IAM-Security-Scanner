
import pytest

from core.findings import create_finding


def test_create_finding():

    finding = create_finding(
        finding_id="S3-001",
        service="S3",
        resource="test-bucket",
        title="Encryption Disabled",
        severity="HIGH",
        description="Bucket encryption is disabled.",
        recommendation="Enable encryption."
    )

    assert finding["finding_id"] == "S3-001"
    assert finding["service"] == "S3"
    assert finding["resource"] == "test-bucket"
    assert finding["severity"] == "HIGH"
    assert finding["status"] == "OPEN"
    assert "detected_at" in finding


def test_invalid_severity():

    with pytest.raises(ValueError):
        create_finding(
            finding_id="S3-002",
            service="S3",
            resource="test-bucket",
            title="Test",
            severity="UNKNOWN",
            description="Test description",
            recommendation="Test recommendation"
        )
