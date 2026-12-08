
from datetime import datetime, timezone
import json
from urllib.parse import unquote

from core.findings import create_finding


# =============================================
# IAM POLICY HELPER FUNCTIONS
# =============================================

def is_unrestricted_admin_policy(policy_document):
    """
    Detect Allow statements with Action:* and Resource:*,
    without a Condition.
    """

    if isinstance(policy_document, str):
        try:
            policy_document = json.loads(
                unquote(policy_document)
            )
        except (json.JSONDecodeError, TypeError):
            return False

    if not isinstance(policy_document, dict):
        return False

    statements = policy_document.get("Statement", [])

    if isinstance(statements, dict):
        statements = [statements]

    for statement in statements:

        if not isinstance(statement, dict):
            continue

        if statement.get("Effect") != "Allow":
            continue

        if statement.get("Condition"):
            continue

        actions = statement.get("Action", [])
        resources = statement.get("Resource", [])

        if isinstance(actions, str):
            actions = [actions]

        if isinstance(resources, str):
            resources = [resources]

        if "*" in actions and "*" in resources:
            return True

    return False


def has_wildcard_service_permissions(policy_document):
    """
    Detect service-level wildcard permissions such as
    s3:* or ec2:* on all resources.
    """

    if isinstance(policy_document, str):
        try:
            policy_document = json.loads(
                unquote(policy_document)
            )
        except (json.JSONDecodeError, TypeError):
            return False

    if not isinstance(policy_document, dict):
        return False

    statements = policy_document.get("Statement", [])

    if isinstance(statements, dict):
        statements = [statements]

    for statement in statements:

        if not isinstance(statement, dict):
            continue

        if statement.get("Effect") != "Allow":
            continue

        if statement.get("Condition"):
            continue

        actions = statement.get("Action", [])
        resources = statement.get("Resource", [])

        if isinstance(actions, str):
            actions = [actions]

        if isinstance(resources, str):
            resources = [resources]

        if "*" not in resources:
            continue

        for action in actions:

            if (
                isinstance(action, str)
                and action.endswith(":*")
                and action != "*"
            ):
                return True

    return False


# =============================================
# IAM-001 TO IAM-005: USER SECURITY CHECKS
# =============================================

def evaluate_users(users, now=None, max_age_days=90):

    if now is None:
        now = datetime.now(timezone.utc)

    findings = []

    for user in users:

        username = user["UserName"]

        # -----------------------------------------
        # IAM-001: MFA configuration
        # -----------------------------------------

        if not user["MFADevices"]:

            finding = create_finding(
                finding_id="IAM-001",
                service="IAM",
                resource=username,
                title="MFA Disabled",
                severity="HIGH",
                description=(
                    f"User {username} has no MFA enabled."
                ),
                recommendation=(
                    "Enable MFA for this IAM user."
                )
            )

            finding.update({
                "type": "MFA_MISSING",
                "username": username,
                "message": (
                    f"User {username} has no MFA enabled"
                )
            })

            findings.append(finding)

        # -----------------------------------------
        # IAM-002 and IAM-003: Access key security
        # -----------------------------------------

        for key in user["AccessKeys"]:

            if key["Status"] != "Active":
                continue

            created = key["CreateDate"]

            if created.tzinfo is None:
                created = created.replace(
                    tzinfo=timezone.utc
                )

            age_days = (now - created).days

            # IAM-002: Old active access key
            if age_days > max_age_days:

                finding = create_finding(
                    finding_id="IAM-002",
                    service="IAM",
                    resource=username,
                    title="Old Active Access Key",
                    severity="MEDIUM",
                    description=(
                        f"Active access key for {username} "
                        f"is {age_days} days old."
                    ),
                    recommendation=(
                        "Rotate the access key and review "
                        "whether it is still required."
                    )
                )

                finding.update({
                    "type": "OLD_ACCESS_KEY",
                    "username": username,
                    "age_days": age_days,
                    "message": (
                        f"User {username} has an active "
                        f"access key older than {max_age_days} days "
                        f"({age_days} days)"
                    )
                })

                findings.append(finding)

            # IAM-003: Unused active access key
            if "LastUsedDate" in key:

                last_used = key["LastUsedDate"]

                if last_used is not None:

                    if last_used.tzinfo is None:
                        last_used = last_used.replace(
                            tzinfo=timezone.utc
                        )

                    unused_days = (now - last_used).days

                else:
                    unused_days = age_days

                if unused_days > max_age_days:

                    finding = create_finding(
                        finding_id="IAM-003",
                        service="IAM",
                        resource=username,
                        title="Unused Active Access Key",
                        severity="MEDIUM",
                        description=(
                            f"Active access key for {username} "
                            f"has not been used for {unused_days} days."
                        ),
                        recommendation=(
                            "Verify whether the key is required. "
                            "Deactivate it if it is no longer needed."
                        )
                    )

                    finding.update({
                        "type": "UNUSED_ACCESS_KEY",
                        "username": username,
                        "unused_days": unused_days,
                        "message": (
                            f"User {username} has an active "
                            f"access key unused for {unused_days} days"
                        )
                    })

                    findings.append(finding)

        # -----------------------------------------
        # IAM-004 and IAM-005: Policy security
        # -----------------------------------------

        for policy in user.get("Policies", []):

            policy_name = policy.get(
                "PolicyName", "Unknown"
            )

            policy_arn = policy.get("PolicyArn", "")

            policy_document = policy.get(
                "PolicyDocument", {}
            )

            # IAM-004: Administrator-level permissions
            is_admin_policy = (
                policy_name == "AdministratorAccess"
                and policy_arn.endswith(
                    ":policy/AdministratorAccess"
                )
            )

            if not is_admin_policy:
                is_admin_policy = is_unrestricted_admin_policy(
                    policy_document
                )

            if is_admin_policy:

                finding = create_finding(
                    finding_id="IAM-004",
                    service="IAM",
                    resource=username,
                    title="Administrator-Level Permissions",
                    severity="HIGH",
                    description=(
                        f"User {username} has unrestricted "
                        f"administrator-level permissions through "
                        f"policy {policy_name}."
                    ),
                    recommendation=(
                        "Review whether administrator access is "
                        "necessary. Apply least-privilege permissions."
                    )
                )

                finding.update({
                    "type": "ADMIN_ACCESS",
                    "username": username,
                    "policy_name": policy_name,
                    "message": (
                        f"User {username} has administrator-level "
                        f"permissions through policy {policy_name}"
                    )
                })

                findings.append(finding)

                continue

            # IAM-005: Wildcard service permissions
            if has_wildcard_service_permissions(
                policy_document
            ):

                finding = create_finding(
                    finding_id="IAM-005",
                    service="IAM",
                    resource=username,
                    title="Wildcard Service Permissions",
                    severity="HIGH",
                    description=(
                        f"User {username} has broad service-level "
                        f"permissions through policy {policy_name}, "
                        f"such as s3:* or ec2:*."
                    ),
                    recommendation=(
                        "Replace wildcard service permissions "
                        "with only the specific actions required. "
                        "Apply least-privilege access."
                    )
                )

                finding.update({
                    "type": "WILDCARD_SERVICE_PERMISSIONS",
                    "username": username,
                    "policy_name": policy_name,
                    "message": (
                        f"User {username} has wildcard service "
                        f"permissions through policy {policy_name}"
                    )
                })

                findings.append(finding)

    return findings


# =============================================
# IAM-006: ROOT ACCOUNT MFA CHECK
# =============================================

def evaluate_root_mfa(account_summary):

    """
    Detect whether AWS root account MFA is enabled.

    AWS Account Summary:
    AccountMFAEnabled = 1 -> MFA enabled
    AccountMFAEnabled = 0 -> MFA disabled
    """

    summary_map = account_summary.get(
        "SummaryMap", {}
    )

    mfa_enabled = summary_map.get(
        "AccountMFAEnabled"
    )

    # Do not create a finding if the information is missing.
    if mfa_enabled not in (0, 1):
        return []

    if mfa_enabled == 0:

        finding = create_finding(
            finding_id="IAM-006",
            service="IAM",
            resource="AWS Root Account",
            title="Root Account MFA Disabled",
            severity="HIGH",
            description=(
                "AWS root account does not have MFA enabled."
            ),
            recommendation=(
                "Enable MFA on the AWS root account immediately. "
                "Prefer a phishing-resistant MFA method."
            )
        )

        finding.update({
            "type": "ROOT_MFA_DISABLED",
            "message": (
                "AWS root account does not have MFA enabled"
            )
        })

        return [finding]

    return []
