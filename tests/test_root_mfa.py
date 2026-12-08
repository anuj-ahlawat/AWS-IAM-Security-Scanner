
import unittest

from checks import evaluate_root_mfa


class TestRootMFA(unittest.TestCase):

    def test_root_mfa_enabled(self):

        account_summary = {
            "SummaryMap": {
                "AccountMFAEnabled": 1
            }
        }

        results = evaluate_root_mfa(
            account_summary
        )

        self.assertEqual(len(results), 0)

    def test_root_mfa_disabled(self):

        account_summary = {
            "SummaryMap": {
                "AccountMFAEnabled": 0
            }
        }

        results = evaluate_root_mfa(
            account_summary
        )

        self.assertEqual(len(results), 1)

        self.assertEqual(
            results[0]["finding_id"],
            "IAM-006"
        )

        self.assertEqual(
            results[0]["type"],
            "ROOT_MFA_DISABLED"
        )

        self.assertEqual(
            results[0]["severity"],
            "HIGH"
        )

    def test_missing_mfa_information(self):

        account_summary = {
            "SummaryMap": {}
        }

        results = evaluate_root_mfa(
            account_summary
        )

        self.assertEqual(len(results), 0)


if __name__ == "__main__":
    unittest.main()
