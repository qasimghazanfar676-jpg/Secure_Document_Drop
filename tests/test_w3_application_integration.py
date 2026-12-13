
"""Week 3 application-level integration and security verification."""

import io
from unittest.mock import patch

from app import app
from tests.csrf_client import csrf_client
from tests import test_leak_trace_integration as fixtures


class Week3ApplicationTests(fixtures.LeakTraceEndToEndTests):

    def test_route_requires_login(self):
        response = self.guest.get("/leak-trace")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.location)
        self.assertEqual(response.headers["Cache-Control"], "no-store")

    def test_post_requires_login(self):
        response = self.guest.post("/leak-trace")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.location)

    def test_deleted_user_session_is_rejected(self):
        client = app.test_client()

        with client.session_transaction() as session:
            session["user_id"] = 999999

        response = client.get("/leak-trace")

        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.location)
        self.assertEqual(response.headers["Cache-Control"], "no-store")

        with client.session_transaction() as session:
            self.assertNotIn("user_id", session)

    def test_authenticated_get(self):
        response = self.owner.get("/leak-trace")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Leak Trace", response.data)
        self.assertIn(b'csrf_token', response.data)
        self.assertNotIn(b'id="trace-result"', response.data)
        self.assertEqual(response.headers["Cache-Control"], "no-store")

    def test_route_rejects_missing_and_invalid_csrf(self):
        client = app.test_client()

        with client.session_transaction() as session:
            session["user_id"] = 1

        for data in ({}, {"csrf_token": "invalid"}):
            with self.subTest(data=data):
                response = client.post("/leak-trace", data=data)
                self.assertEqual(response.status_code, 400)
                self.assertEqual(
                    response.headers["Cache-Control"], "no-store"
                )

    def test_missing_upload_is_invalid(self):
        response = self.owner.post("/leak-trace")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"File could not be checked", response.data)

    def test_invalid_upload_is_rejected(self):
        response = self.owner.post(
            "/leak-trace",
            data={"document": (io.BytesIO(b"not a PNG"), "fake.png")},
            content_type="multipart/form-data"
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"File could not be checked", response.data)
        self.assertEqual(response.headers["Cache-Control"], "no-store")

    def test_real_route_match_and_owner_isolation(self):
        doc, token = self.share(
            "route.png", fixtures.sample("PNG"), "Route Recipient"
        )
        received = self.receive(token)

        public_id = self.rows(
            "SELECT public_id FROM links WHERE document_id = ?",
            (doc["id"],)
        )[0]["public_id"]

        def submit(client):
            return client.post(
                "/leak-trace",
                data={"document": (io.BytesIO(received), "leaked.png")},
                content_type="multipart/form-data"
            )

        matched = submit(self.owner)
        self.assertEqual(matched.status_code, 200)
        self.assertIn(b"Candidate match", matched.data)
        self.assertIn(public_id.encode(), matched.data)
        self.assertIn(b"Route Recipient", matched.data)
        self.assertNotIn(token.encode(), matched.data)
        self.assertEqual(matched.headers["Cache-Control"], "no-store")

        other = csrf_client(app)
        self.assertEqual(other.post("/login", data={
            "username": "owner_b",
            "password": fixtures.PASSWORD
        }).status_code, 302)

        unmatched = submit(other)
        self.assertEqual(unmatched.status_code, 200)
        self.assertIn(b"No match found", unmatched.data)
        self.assertNotIn(public_id.encode(), unmatched.data)
        self.assertNotIn(b"Route Recipient", unmatched.data)

    def test_type_error_details_are_not_exposed(self):
        with patch("app.trace_leak", side_effect=TypeError("PRIVATE_DETAIL")):
            response = self.owner.post("/leak-trace")

        self.assertEqual(response.status_code, 500)
        self.assertNotIn(b"PRIVATE_DETAIL", response.data)
        self.assertEqual(response.headers["Cache-Control"], "no-store")

    def test_dashboard_warning_is_owner_specific(self):
        warning = b"Suspicious activity has been detected"

        with patch("app.get_owner_alerts", return_value=[]) as alerts:
            response = self.owner.get("/dashboard")
            self.assertEqual(response.status_code, 200)
            self.assertNotIn(warning, response.data)
            alerts.assert_called_once_with(1)

        with patch("app.get_owner_alerts", return_value=[{
            "ip": "192.0.2.99",
            "detail": "PRIVATE_ALERT_DETAIL"
        }]) as alerts:
            response = self.owner.get("/dashboard")
            self.assertEqual(response.status_code, 200)
            self.assertIn(warning, response.data)
            self.assertNotIn(b"192.0.2.99", response.data)
            self.assertNotIn(b"PRIVATE_ALERT_DETAIL", response.data)
            alerts.assert_called_once_with(1)
