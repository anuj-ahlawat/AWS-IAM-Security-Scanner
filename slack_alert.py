
import os
import requests

from dotenv import load_dotenv

load_dotenv()

WEBHOOK_URL = os.getenv("SLACK_WEBHOOK_URL")


def send_slack_alert(findings, total_users):

    if not WEBHOOK_URL:
        raise ValueError(
            "SLACK_WEBHOOK_URL is missing from .env"
        )

    if not findings:

        message = (
            "*AWS IAM Security Scan Complete*\n"
            "Status: No security findings detected.\n"
            f"Total IAM users scanned: {total_users}"
        )

    else:

        alert_lines = []

        for finding in findings:

            severity = finding["severity"]
            description = finding["message"]

            alert_lines.append(
                f"• *{severity}* - {description}"
            )

        message = (
            "*AWS IAM SECURITY ALERT*\n"
            f"Total IAM users scanned: {total_users}\n"
            f"Total security findings: {len(findings)}\n\n"
            + "\n".join(alert_lines)
        )

    response = requests.post(
        WEBHOOK_URL,
        json={"text": message},
        timeout=15
    )

    response.raise_for_status()

    print("\nSlack alert sent successfully!")
