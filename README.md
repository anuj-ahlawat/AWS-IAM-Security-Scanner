# AWS IAM Misconfiguration Scanner & Slack Alert Bot

A Python-based AWS cloud security auditing tool that identifies common IAM security misconfigurations and sends automated security notifications to Slack.

The project uses **Boto3 and AWS IAM APIs** to inspect IAM users, evaluate MFA configurations, identify aging access keys, and report security findings.

## Overview

Poor IAM configurations can expose AWS environments to unauthorized access and credential compromise. This tool helps identify two common IAM security risks through automated, read-only auditing.

It is designed as a lightweight cloud security project for learning AWS IAM security, Python automation, and security monitoring.

## Features

- **MFA Detection:** Identifies IAM users without registered MFA devices.
- **Access Key Auditing:** Detects active access keys older than 90 days.
- **Automated Scanning:** Retrieves IAM user information using Python and Boto3.
- **Slack Notifications:** Sends security findings through Slack Incoming Webhooks.
- **Severity Classification:** Categorizes findings as HIGH or MEDIUM.
- **Automated Unit Testing:** Tests security detection logic using Python Unittest.
- **Read-Only Permissions:** Uses limited IAM listing permissions without modifying AWS resources.

## Security Checks

| Security Check | Detection Criteria | Severity |
|---|---|---|
| Missing MFA | IAM user has no registered MFA device | HIGH |
| Old Access Key | Active access key is older than 90 days | MEDIUM |

## Technology Stack

- **Language:** Python
- **Cloud Platform:** Amazon Web Services (AWS)
- **Cloud Security:** AWS Identity and Access Management (IAM)
- **SDK:** Boto3
- **Notifications:** Slack Incoming Webhooks
- **HTTP Requests:** Requests
- **Configuration:** Python Dotenv
- **Testing:** Python Unittest
- **Version Control:** Git and GitHub

## Project Structure

```text
AWS-IAM-Security-Scanner/
│
├── scanner.py
├── checks.py
├── slack_alert.py
├── requirements.txt
├── .env.example
├── .gitignore
├── README.md
│
└── tests/
    └── test_checks.py
```

## Architecture

```text
        AWS IAM
           |
           v
     Python Scanner
        (Boto3)
           |
           v
    Retrieve IAM Users
           |
           v
    Security Checks
      /         \
     v           v
 Missing MFA   Old Access Keys
      \         /
       v       v
      Findings
           |
           v
    Slack Alert Bot
           |
           v
     Slack Channel
```

## Prerequisites

Before running the project, make sure you have:

- Python 3.10 or later
- AWS account with IAM access
- AWS CLI installed and configured
- Slack workspace with permission to create an Incoming Webhook
- Git installed

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/anuj-ahlawat/AWS-IAM-Security-Scanner.git

cd AWS-IAM-Security-Scanner
```

### 2. Create a virtual environment

```bash
python3 -m venv .venv

source .venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure AWS credentials

Configure a dedicated AWS CLI profile:

```bash
aws configure --profile iam-scanner
```

Enter the credentials of your dedicated IAM scanner user when prompted.

Verify the configured identity:

```bash
aws sts get-caller-identity --profile iam-scanner
```

The scanner uses the `iam-scanner` profile to connect to AWS.

### 5. Configure Slack webhook

Create a Slack Incoming Webhook and copy its URL.

Create a local `.env` file:

```bash
cp .env.example .env
```

Add your webhook URL:

```env
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/YOUR/WEBHOOK/URL
```

**Security note:** Never commit your actual `.env` file or expose your Slack webhook URL publicly.

## AWS IAM Permissions

The scanner requires read-only IAM permissions.

Attach the following policy to the dedicated IAM scanner user:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "iam:ListUsers",
        "iam:ListMFADevices",
        "iam:ListAccessKeys"
      ],
      "Resource": "*"
    }
  ]
}
```

The scanner only retrieves IAM configuration information. It does not create, modify, or delete AWS IAM resources.

## Running the Scanner

Execute:

```bash
python scanner.py
```

The scanner will:

1. Connect to AWS using the configured IAM profile.
2. Retrieve IAM users.
3. Collect MFA device information.
4. Retrieve access key metadata.
5. Evaluate security configurations.
6. Display findings in the terminal.
7. Send a Slack notification.

## Running Unit Tests

Execute:

```bash
python -m unittest discover -s tests -v
```

The tests validate the security detection logic, including:

- Detection of users without MFA.
- Recognition of users with MFA.
- Detection of active access keys older than 90 days.
- Exclusion of recent access keys.
- Exclusion of inactive access keys.

## Example Security Findings

```text
========== AWS IAM SECURITY SCAN ==========

Total IAM Users: 5
Total Findings: 2

[HIGH] User test-user has no MFA enabled

[MEDIUM] User test-user has an active access key
older than 90 days (120 days)
```

*Illustrative output only. Actual results depend on the AWS environment being scanned.*

## Security Considerations

- Use a dedicated IAM user for scanning.
- Follow the principle of least privilege.
- Never use AWS root account credentials.
- Keep AWS access keys and Slack webhook URLs outside Git.
- Store sensitive configuration in environment variables.
- Run scans only against AWS environments you own or are authorized to audit.

## Future Enhancements

Potential improvements include:

- Additional IAM security and misconfiguration checks.
- HTML security assessment reports.
- Overall IAM security scoring.
- Automated scheduled scanning.
- GitHub Actions integration.
- Detailed remediation recommendations.

## Disclaimer

This project is developed for educational purposes and authorized AWS security auditing only.

The findings are based on the checks implemented in the scanner and should not be considered a complete AWS security assessment.

---

**Developed by Anuj Ahlawat**

GitHub: https://github.com/anuj-ahlawat