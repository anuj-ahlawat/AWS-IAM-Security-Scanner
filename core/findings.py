
from datetime import datetime, timezone


VALID_SEVERITIES = {
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW",
    "INFO"
}


def create_finding(
    finding_id,
    service,
    resource,
    title,
    severity,
    description,
    recommendation
):
    """
    Creates a standardized AWS security finding.
    """

    severity = severity.upper()

    if severity not in VALID_SEVERITIES:
        raise ValueError(f"Invalid severity: {severity}")

    return {
        "finding_id": finding_id,
        "service": service,
        "resource": resource,
        "title": title,
        "severity": severity,
        "description": description,
        "recommendation": recommendation,
        "status": "OPEN",
        "detected_at": datetime.now(timezone.utc).isoformat()
    }
