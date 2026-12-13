"""W3-T6: isolated CSRF comparison using synthetic state."""

import unittest
from flask import Flask, session


class TestAttack6TeachingFixture(unittest.TestCase):

    def setUp(self):
        demo = Flask(__name__)
        demo.config.update(
            TESTING=True,
            SECRET_KEY="disposable-csrf-fixture-only",
        )

        state = {
            "link_id": 1,
            "owner_id": 1,
            "revoked": False,
        }
        self.state = state

        @demo.post("/links/1/revoke")
        def revoke():
            if session.get("user_id") != state["owner_id"]:
                return "Forbidden", 403

            # Deliberately isolated comparison:
            # no CSRF verification in this teaching fixture.
            state["revoked"] = True
            return "", 204

        self.client = demo.test_client()

        with self.client.session_transaction() as saved:
            saved["user_id"] = 1

    def test_missing_token_changes_fixture_state(self):
        self.assertFalse(self.state["revoked"])

        response = self.client.post("/links/1/revoke")

        self.assertEqual(response.status_code, 204)
        self.assertTrue(self.state["revoked"])

        print("[COMPARISON FIXTURE] Missing token: HTTP 204")
        print("[COMPARISON FIXTURE] Synthetic link revoked")

    def test_invalid_token_changes_fixture_state(self):
        self.assertFalse(self.state["revoked"])

        response = self.client.post(
            "/links/1/revoke",
            data={"csrf_token": "invalid"},
        )

        self.assertEqual(response.status_code, 204)
        self.assertTrue(self.state["revoked"])

        print("[COMPARISON FIXTURE] Invalid token: HTTP 204")
        print("[COMPARISON FIXTURE] Synthetic link revoked")


if __name__ == "__main__":
    unittest.main()
