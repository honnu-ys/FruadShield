"""Unit tests for the FraudShield heuristic fraud detection engine."""

import unittest

from backend.fraud_engine import analyze_content


class TestFraudEngine(unittest.TestCase):
    def test_aws_signin_url_is_low_risk(self):
        result = analyze_content("https://signin.aws.amazon.com/console", "url")
        self.assertEqual(result["risk_level"], "LOW")
        self.assertLess(result["risk_score"], 30)

    def test_normal_informational_message_is_low_risk(self):
        result = analyze_content(
            "Hi team, our weekly design sync is moved to 3 PM tomorrow in Room 4B. Let me know if you need the slide deck.",
            "message",
        )
        self.assertEqual(result["risk_level"], "LOW")
        self.assertLess(result["risk_score"], 30)

    def test_otp_scam_message_is_high_risk(self):
        result = analyze_content(
            "URGENT: Your bank account will be blocked in 2 hours. Share the 6-digit OTP sent to your phone immediately with our support agent or click http://192.168.1.45/verify to avoid suspension.",
            "message",
        )
        self.assertEqual(result["risk_level"], "HIGH")
        self.assertGreaterEqual(result["risk_score"], 60)

    def test_fake_bank_suspension_message_is_high_risk(self):
        result = analyze_content(
            "Dear Customer, your HDFC Bank netbanking has been suspended due to incomplete KYC. Update your PAN and debit card PIN immediately at http://hdfc-kyc-update.top/login within 24 hrs.",
            "message",
        )
        self.assertEqual(result["risk_level"], "HIGH")
        self.assertGreaterEqual(result["risk_score"], 60)

    def test_fake_internship_registration_fee_is_high_risk(self):
        result = analyze_content(
            "Congratulations! You are selected for a remote Google Software Intern role with Rs 45,000 stipend. Pay a refundable registration fee of Rs 1,999 via UPI before 6 PM to confirm your offer letter.",
            "message",
        )
        self.assertEqual(result["risk_level"], "HIGH")
        self.assertGreaterEqual(result["risk_score"], 60)

    def test_ip_based_url_flagged(self):
        result = analyze_content("http://185.220.101.44/auth/login.php", "url")
        self.assertEqual(result["risk_level"], "HIGH")
        ids = {ind["id"] for ind in result["indicators"]}
        self.assertIn("url_ip_host", ids)

    def test_excessive_subdomains_url_flagged(self):
        result = analyze_content(
            "https://secure.login.verify.account.update-billing.example-portal.ru/auth",
            "url",
        )
        self.assertEqual(result["risk_level"], "HIGH")
        ids = {ind["id"] for ind in result["indicators"]}
        self.assertIn("url_excessive_subdomains", ids)

    def test_url_shortener_flagged(self):
        result = analyze_content("https://bit.ly/3xClaimPrizeNow", "url")
        self.assertIn(result["risk_level"], ("MEDIUM", "HIGH"))
        ids = {ind["id"] for ind in result["indicators"]}
        self.assertIn("url_shortener", ids)


if __name__ == "__main__":
    unittest.main()
