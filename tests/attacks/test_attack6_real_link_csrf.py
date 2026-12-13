"""W3-T6: CSRF protection with existing synthetic sharing links."""

import unittest

from app import app
from tests.test_route_authorization import TestRouteAuthorization


class TestAttack6RealLinkCSRF(TestRouteAuthorization):

    def test_missing_token_preserves_existing_link(self):
        before = self.snapshot()

        # Use a plain client so the automatic CSRF test helper
        # cannot insert a valid token.
        client = app.test_client()

        with client.session_transaction() as session:
            session["user_id"] = 1

        response = client.post("/links/1/revoke")

        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.snapshot(), before)

        print("[SECURE] Missing token: HTTP 400")
        print("[SECURE] Existing sharing link unchanged")

    def test_invalid_token_preserves_existing_link(self):
        before = self.snapshot()

        client = app.test_client()

        with client.session_transaction() as session:
            session["user_id"] = 1

        response = client.post(
            "/links/1/revoke",
            data={"csrf_token": "invalid"}
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.snapshot(), before)

        print("[SECURE] Invalid token: HTTP 400")
        print("[SECURE] Existing sharing link unchanged")

    def test_valid_token_allows_owner_revocation(self):
        before = self.snapshot()

        # Existing fixture uses csrf_client, which automatically
        # supplies a valid session-bound CSRF token.
        response = self.owner_a.post("/links/1/revoke")

        self.assertIn(response.status_code, (200, 302, 303))
        self.assertNotEqual(self.snapshot(), before)

        print("[CONTROL] Valid token: request accepted")
        print("[CONTROL] Existing sharing link state changed")


if __name__ == "__main__":
    unittest.main()
