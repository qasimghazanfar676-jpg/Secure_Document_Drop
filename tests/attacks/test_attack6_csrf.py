import unittest

from app import app
from tests.test_security import SecurityTests


class TestAttack6CSRF(SecurityTests):

    def authenticate_session(self):
        with self.client.session_transaction() as saved:
            saved["user_id"] = 1

    def assert_session_preserved(self):
        with self.client.session_transaction() as saved:
            self.assertEqual(saved.get("user_id"), 1)

    def test_attack6_missing_token(self):
        self.authenticate_session()

        response = self.client.post("/logout")

        self.assertEqual(response.status_code, 400)
        self.assert_session_preserved()

        print("[SECURE] Missing CSRF token: HTTP 400")
        print("[SECURE] Authenticated session preserved")

    def test_attack6_invalid_token(self):
        self.authenticate_session()
        self.token()

        response = self.client.post(
            "/logout", data={"csrf_token": "invalid"}
        )

        self.assertEqual(response.status_code, 400)
        self.assert_session_preserved()

        print("[SECURE] Invalid CSRF token: HTTP 400")
        print("[SECURE] Authenticated session preserved")

    def test_attack6_valid_token(self):
        self.authenticate_session()
        token = self.token()

        response = self.client.post(
            "/logout", data={"csrf_token": token}
        )

        self.assertEqual(response.status_code, 302)

        with self.client.session_transaction() as saved:
            self.assertNotIn("user_id", saved)

        print("[CONTROL] Valid CSRF token: HTTP 302")
        print("[CONTROL] Legitimate logout successful")


if __name__ == "__main__":
    unittest.main()
