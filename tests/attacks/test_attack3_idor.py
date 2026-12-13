import unittest

from tests import test_route_authorization as fixtures


class TestAttack3IDOR(fixtures.TestRouteAuthorization):

    def test_attack3_secure_preview(self):
        before = self.snapshot()

        response = self.owner_b.get("/document/1/preview")

        self.assertEqual(response.status_code, 404)
        self.assertEqual(before, self.snapshot())
        self.decrypt.assert_not_called()

        print("[SECURE] Cross-owner preview: HTTP 404")
        print("[SECURE] Document decryption prevented")
        print("[SECURE] Database state unchanged")

    def test_attack3_secure_revoke(self):
        before = self.snapshot()

        response = self.owner_b.post("/links/1/revoke")

        self.assertEqual(response.status_code, 404)
        self.assertEqual(before, self.snapshot())

        print("[SECURE] Cross-owner revocation: HTTP 404")
        print("[SECURE] Sharing link unchanged")

    def test_attack3_owner_control(self):
        response = self.owner_a.get("/documents/1/share")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"ABC121", response.data)
        self.assertNotIn(b"ABC122", response.data)

        print("[CONTROL] Owner access: HTTP 200")
        print("[CONTROL] Owner-specific link visible")



class TestAttack3TeachingFixture(unittest.TestCase):

    def setUp(self):
        import sqlite3
        from flask import Flask, session, abort

        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)

        self.db.executescript("""
            CREATE TABLE documents (
                id INTEGER PRIMARY KEY,
                owner_id INTEGER NOT NULL,
                content TEXT NOT NULL
            );

            CREATE TABLE links (
                id INTEGER PRIMARY KEY,
                document_id INTEGER NOT NULL,
                revoked INTEGER DEFAULT 0
            );

            INSERT INTO documents VALUES
                (1, 1, 'Synthetic Alice document'),
                (2, 2, 'Synthetic Bob document');

            INSERT INTO links VALUES (1, 1, 0), (2, 2, 0);
        """)

        demo = Flask(__name__)
        demo.config.update(
            TESTING=True,
            SECRET_KEY="disposable-test-fixture-only"
        )

        @demo.route("/preview/<int:doc_id>")
        def preview(doc_id):
            if "user_id" not in session:
                abort(401)

            row = self.db.execute(
                "SELECT content FROM documents WHERE id = ?",
                (doc_id,)
            ).fetchone()

            if row is None:
                abort(404)

            return row[0]

        @demo.route("/revoke/<int:link_id>", methods=["POST"])
        def revoke(link_id):
            if "user_id" not in session:
                abort(401)

            self.db.execute(
                "UPDATE links SET revoked = 1 WHERE id = ?",
                (link_id,)
            )
            self.db.commit()
            return "", 204

        self.client = demo.test_client()

        with self.client.session_transaction() as session:
            session["user_id"] = 2

    def test_vulnerable_preview(self):
        response = self.client.get("/preview/1")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, b"Synthetic Alice document")

        print("[VULNERABLE FIXTURE] Cross-owner preview: HTTP 200")
        print("[VULNERABLE FIXTURE] Synthetic private content disclosed")

    def test_vulnerable_revoke(self):
        before = self.db.execute(
            "SELECT revoked FROM links WHERE id = 1"
        ).fetchone()[0]

        response = self.client.post("/revoke/1")

        after = self.db.execute(
            "SELECT revoked FROM links WHERE id = 1"
        ).fetchone()[0]

        self.assertEqual(response.status_code, 204)
        self.assertEqual(before, 0)
        self.assertEqual(after, 1)

        print("[VULNERABLE FIXTURE] Cross-owner revocation: HTTP 204")
        print("[VULNERABLE FIXTURE] Revoked state changed from 0 to 1")


if __name__ == "__main__":
    unittest.main()
