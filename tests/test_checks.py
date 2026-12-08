
import unittest

from datetime import datetime, timezone, timedelta

from checks import evaluate_users


class TestIAMScanner(unittest.TestCase):

    def setUp(self):
        self.now = datetime(
            2026, 12, 4, tzinfo=timezone.utc
        )

    def make_user(self, mfa, keys):
        return {
            "UserName": "test-user",
            "MFADevices": mfa,
            "AccessKeys": keys
        }

    # -----------------------------------------
    # IAM-001: MFA checks
    # -----------------------------------------

    def test_user_without_mfa(self):
        user = self.make_user([], [])

        results = evaluate_users([user], self.now)

        self.assertEqual(len(results), 1)
        self.assertEqual(
            results[0]["type"], "MFA_MISSING"
        )

    def test_user_with_mfa(self):
        user = self.make_user(
            [{"SerialNumber": "test-device"}], []
        )

        results = evaluate_users([user], self.now)

        self.assertEqual(len(results), 0)

    # -----------------------------------------
    # IAM-002: Access key age checks
    # -----------------------------------------

    def test_old_active_access_key(self):
        old_date = self.now - timedelta(days=120)

        key = {
            "Status": "Active",
            "CreateDate": old_date
        }

        user = self.make_user(
            [{"SerialNumber": "test-device"}], [key]
        )

        results = evaluate_users([user], self.now)

        self.assertEqual(len(results), 1)
        self.assertEqual(
            results[0]["type"], "OLD_ACCESS_KEY"
        )

    def test_recent_access_key(self):
        recent_date = self.now - timedelta(days=30)

        key = {
            "Status": "Active",
            "CreateDate": recent_date
        }

        user = self.make_user(
            [{"SerialNumber": "test-device"}], [key]
        )

        results = evaluate_users([user], self.now)

        self.assertEqual(len(results), 0)

    def test_inactive_old_access_key(self):
        old_date = self.now - timedelta(days=120)

        key = {
            "Status": "Inactive",
            "CreateDate": old_date
        }

        user = self.make_user(
            [{"SerialNumber": "test-device"}], [key]
        )

        results = evaluate_users([user], self.now)

        self.assertEqual(len(results), 0)

    # -----------------------------------------
    # IAM-003: Unused access key checks
    # -----------------------------------------

    def test_unused_active_access_key(self):
        old_date = self.now - timedelta(days=120)

        key = {
            "Status": "Active",
            "CreateDate": old_date,
            "LastUsedDate": self.now - timedelta(days=100)
        }

        user = self.make_user(
            [{"SerialNumber": "test-device"}], [key]
        )

        results = evaluate_users([user], self.now)

        unused_findings = [
            finding for finding in results
            if finding["type"] == "UNUSED_ACCESS_KEY"
        ]

        self.assertEqual(len(unused_findings), 1)
        self.assertEqual(
            unused_findings[0]["unused_days"], 100
        )

    # -----------------------------------------
    # IAM-004: Administrator access checks
    # -----------------------------------------

    def test_administrator_access_policy(self):

        user = self.make_user(
            [{"SerialNumber": "test-device"}], []
        )

        user["Policies"] = [{
            "PolicyName": "AdministratorAccess",
            "PolicyArn": (
                "arn:aws:iam::aws:policy/AdministratorAccess"
            ),
            "PolicyDocument": {}
        }]

        results = evaluate_users([user], self.now)

        admin_findings = [
            finding for finding in results
            if finding["type"] == "ADMIN_ACCESS"
        ]

        self.assertEqual(len(admin_findings), 1)
        self.assertEqual(
            admin_findings[0]["finding_id"], "IAM-004"
        )

    def test_inline_wildcard_admin_policy(self):

        user = self.make_user(
            [{"SerialNumber": "test-device"}], []
        )

        user["Policies"] = [{
            "PolicyName": "FullAccessInline",
            "PolicyArn": "",
            "PolicyDocument": {
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": "*",
                    "Resource": "*"
                }]
            }
        }]

        results = evaluate_users([user], self.now)

        admin_findings = [
            finding for finding in results
            if finding["type"] == "ADMIN_ACCESS"
        ]

        self.assertEqual(len(admin_findings), 1)

    def test_limited_policy_not_admin(self):

        user = self.make_user(
            [{"SerialNumber": "test-device"}], []
        )

        user["Policies"] = [{
            "PolicyName": "ReadOnlyS3",
            "PolicyArn": "",
            "PolicyDocument": {
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": ["s3:GetObject"],
                    "Resource": "*"
                }]
            }
        }]

        results = evaluate_users([user], self.now)

        admin_findings = [
            finding for finding in results
            if finding["type"] == "ADMIN_ACCESS"
        ]

        self.assertEqual(len(admin_findings), 0)

    # -----------------------------------------
    # IAM-005: Wildcard service permissions
    # -----------------------------------------

    def test_wildcard_s3_permissions(self):

        user = self.make_user(
            [{"SerialNumber": "test-device"}], []
        )

        user["Policies"] = [{
            "PolicyName": "S3FullAccess",
            "PolicyArn": "",
            "PolicyDocument": {
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": "s3:*",
                    "Resource": "*"
                }]
            }
        }]

        results = evaluate_users([user], self.now)

        findings = [
            finding for finding in results
            if finding["type"] == "WILDCARD_SERVICE_PERMISSIONS"
        ]

        self.assertEqual(len(findings), 1)
        self.assertEqual(
            findings[0]["finding_id"], "IAM-005"
        )

    def test_wildcard_ec2_permissions(self):

        user = self.make_user(
            [{"SerialNumber": "test-device"}], []
        )

        user["Policies"] = [{
            "PolicyName": "EC2FullAccess",
            "PolicyArn": "",
            "PolicyDocument": {
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": "ec2:*",
                    "Resource": "*"
                }]
            }
        }]

        results = evaluate_users([user], self.now)

        findings = [
            finding for finding in results
            if finding["type"] == "WILDCARD_SERVICE_PERMISSIONS"
        ]

        self.assertEqual(len(findings), 1)

    def test_specific_action_not_flagged(self):

        user = self.make_user(
            [{"SerialNumber": "test-device"}], []
        )

        user["Policies"] = [{
            "PolicyName": "S3ReadOnly",
            "PolicyArn": "",
            "PolicyDocument": {
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": "s3:GetObject",
                    "Resource": "*"
                }]
            }
        }]

        results = evaluate_users([user], self.now)

        findings = [
            finding for finding in results
            if finding["type"] == "WILDCARD_SERVICE_PERMISSIONS"
        ]

        self.assertEqual(len(findings), 0)


if __name__ == "__main__":
    unittest.main()
