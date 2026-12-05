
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


if __name__ == "__main__":

    unittest.main()
