
import boto3

from slack_alert import send_slack_alert
from checks import evaluate_users


def scan_iam():

    # Connect using the dedicated AWS CLI profile
    session = boto3.Session(profile_name="iam-scanner")

    iam = session.client("iam")

    users_data = []

    # Get all IAM users using pagination
    user_paginator = iam.get_paginator("list_users")

    for page in user_paginator.paginate():

        for user in page["Users"]:

            username = user["UserName"]

            # -----------------------------------------
            # 1. Get MFA devices
            # -----------------------------------------

            mfa_devices = []

            mfa_paginator = iam.get_paginator(
                "list_mfa_devices"
            )

            for mfa_page in mfa_paginator.paginate(
                UserName=username
            ):

                mfa_devices.extend(
                    mfa_page["MFADevices"]
                )

            # -----------------------------------------
            # 2. Get access keys and last-used details
            # -----------------------------------------

            access_keys = []

            key_paginator = iam.get_paginator(
                "list_access_keys"
            )

            for key_page in key_paginator.paginate(
                UserName=username
            ):

                for key in key_page["AccessKeyMetadata"]:

                    access_key_id = key["AccessKeyId"]

                    last_used_response = (
                        iam.get_access_key_last_used(
                            AccessKeyId=access_key_id
                        )
                    )

                    last_used_info = last_used_response.get(
                        "AccessKeyLastUsed", {}
                    )

                    key["LastUsedDate"] = (
                        last_used_info.get("LastUsedDate")
                    )

                    access_keys.append(key)

            # -----------------------------------------
            # 3. Get attached managed policies
            # -----------------------------------------

            policies = []

            attached_paginator = iam.get_paginator(
                "list_attached_user_policies"
            )

            for policy_page in attached_paginator.paginate(
                UserName=username
            ):

                for attached_policy in policy_page[
                    "AttachedPolicies"
                ]:

                    policy_arn = attached_policy["PolicyArn"]

                    # Get managed policy details
                    policy_info = iam.get_policy(
                        PolicyArn=policy_arn
                    )

                    version_id = policy_info["Policy"][
                        "DefaultVersionId"
                    ]

                    # Get default policy version document
                    version_response = iam.get_policy_version(
                        PolicyArn=policy_arn,
                        VersionId=version_id
                    )

                    policies.append({
                        "PolicyName": attached_policy["PolicyName"],
                        "PolicyArn": policy_arn,
                        "PolicyDocument": version_response[
                            "PolicyVersion"
                        ]["Document"]
                    })

            # -----------------------------------------
            # 4. Get inline policies
            # -----------------------------------------

            inline_paginator = iam.get_paginator(
                "list_user_policies"
            )

            for inline_page in inline_paginator.paginate(
                UserName=username
            ):

                for policy_name in inline_page["PolicyNames"]:

                    inline_response = iam.get_user_policy(
                        UserName=username,
                        PolicyName=policy_name
                    )

                    policies.append({
                        "PolicyName": policy_name,
                        "PolicyArn": "",
                        "PolicyDocument": inline_response[
                            "PolicyDocument"
                        ]
                    })

            # -----------------------------------------
            # 5. Store collected user information
            # -----------------------------------------

            users_data.append({
                "UserName": username,
                "MFADevices": mfa_devices,
                "AccessKeys": access_keys,
                "Policies": policies
            })

    # -----------------------------------------
    # 6. Run IAM security checks
    # -----------------------------------------

    findings = evaluate_users(users_data)

    return users_data, findings


# =============================================
# Main execution
# =============================================

if __name__ == "__main__":

    users, findings = scan_iam()

    print("\n========== AWS IAM SECURITY SCAN ==========")

    print(f"Total IAM Users: {len(users)}")

    print(f"Total Findings: {len(findings)}")

    if findings:

        print("\n========== SECURITY FINDINGS ==========")

        for finding in findings:

            print(
                f"\n[{finding['severity']}] "
                f"{finding['finding_id']}"
            )

            print(f"Service: {finding['service']}")
            print(f"Resource: {finding['resource']}")
            print(f"Title: {finding['title']}")
            print(f"Message: {finding['message']}")
            print(
                f"Recommendation: "
                f"{finding['recommendation']}"
            )

    else:

        print("\nNo security misconfigurations found.")

    # Send Slack notification
    send_slack_alert(findings, len(users))
