
from datetime import datetime, timezone


def evaluate_users(users, now=None, max_age_days=90):

    if now is None:
        now = datetime.now(timezone.utc)

    findings = []

    for user in users:

        username = user["UserName"]

        # Check 1: MFA configuration
        if not user["MFADevices"]:

            findings.append({
                "severity": "HIGH",
                "type": "MFA_MISSING",
                "username": username,
                "message": f"User {username} has no MFA enabled"
            })

        # Check 2: Access key age
        for key in user["AccessKeys"]:

            if key["Status"] != "Active":
                continue

            created = key["CreateDate"]

            # Handle timezone-naive test dates
            if created.tzinfo is None:
                created = created.replace(tzinfo=timezone.utc)

            age_days = (now - created).days

            if age_days > max_age_days:

                findings.append({
                    "severity": "MEDIUM",
                    "type": "OLD_ACCESS_KEY",
                    "username": username,
                    "age_days": age_days,
                    "message": (
                        f"User {username} has an active "
                        f"access key older than 90 days "
                        f"({age_days} days)"
                    )
                })

    return findings
