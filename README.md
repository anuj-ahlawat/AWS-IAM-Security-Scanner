
# AWS IAM Misconfiguration Scanner & Slack Alert Bot

## Overview

A Python-based AWS IAM security auditing tool
that detects common identity and access management
misconfigurations and sends automated alerts to Slack.

## Features

- Detects IAM users without MFA.
- Identifies active access keys older than 90 days.
- Uses Boto3 to retrieve IAM configurations.
- Sends security alerts through Slack Incoming Webhooks.
- Includes automated unit tests.
- Uses read-only AWS IAM permissions.

## Technologies

- Python
- AWS IAM
- Boto3
- AWS CLI
- Slack Incoming Webhooks
- Requests
- Python Unittest
- Git and GitHub

## Security Checks

| Check | Severity |
|---|---|
| Missing MFA | HIGH |
| Active access key older than 90 days | MEDIUM |

## Installation

1. Clone the repository.
2. Create a virtual environment.
3. Install requirements.
4. Configure AWS credentials.
5. Configure Slack webhook in .env.
6. Run python scanner.py.

## Testing

Run:

python -m unittest discover -s tests -v

## Disclaimer

This project is intended for educational and
authorized AWS security auditing purposes.
