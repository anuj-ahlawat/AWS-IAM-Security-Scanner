from slack_alert import send_slack_alert
import boto3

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

            # Get MFA devices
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

            # Get access keys
            access_keys = []

            key_paginator = iam.get_paginator(
                "list_access_keys"
            )

            for key_page in key_paginator.paginate(
                UserName=username
            ):
                access_keys.extend(
                    key_page["AccessKeyMetadata"]
                )

            users_data.append({
                "UserName": username,
                "MFADevices": mfa_devices,
                "AccessKeys": access_keys
            })

    # Run security checks
    findings = evaluate_users(users_data)

    return users_data, findings


if __name__ == "__main__":

    users, findings = scan_iam()

    print("\n========== AWS IAM SECURITY SCAN ==========")

    print(f"Total IAM Users: {len(users)}")

    print(f"Total Findings: {len(findings)}")

    if findings:

        for finding in findings:

            print(
                f"[{finding['severity']}] "
                f"{finding['message']}"
            )

    else:

        print("No security misconfigurations found.")

    send_slack_alert(findings, len(users))