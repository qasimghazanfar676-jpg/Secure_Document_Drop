"""W3-P2-T3 end to end: real upload, real share link, real recipient view, then trace_leak.

Uses the actual application with temporary data and a fresh DOC_KEY. The /leak-trace route is
Person 1's integration work, so this test calls trace_leak directly with the bytes the real
recipient route delivered. Synthetic documents only.
"""

import io
import os
import re
import secrets
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from PIL import Image
from pypdf import PdfWriter
from werkzeug.datastructures import FileStorage

os.environ.setdefault("SECRET_KEY", secrets.token_hex(32))  # app.py refuses to import without one

from app import app  # noqa: E402
from auth import hash_password
from db import get_db, init_db, utcnow_str
from leak_trace import trace_leak
from ratelimit import limiter
from tests.csrf_client import csrf_client

PASSWORD = "IntegrationTest123!"


def sample(kind):
    buffer = io.BytesIO()
    if kind == "PDF":
        writer = PdfWriter()
        writer.add_blank_page(width=300, height=400)
        writer.write(buffer)
    else:
        Image.new("RGB", (640, 400), "white").save(buffer, kind)
    return buffer.getvalue()


class LeakTraceEndToEndTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        env = patch.dict(os.environ, {"DOC_KEY": secrets.token_hex(32), "UPLOAD_DIR": str(root / "uploads")})
        env.start()
        self.addCleanup(env.stop)
        config = patch.dict(app.config, {"TESTING": True, "PROPAGATE_EXCEPTIONS": False,
                                         "SECRET_KEY": secrets.token_hex(32),
                                         "DATABASE_PATH": str(root / "test.db")})
        config.start()
        self.addCleanup(config.stop)
        limiter.reset()
        self.addCleanup(limiter.reset)
        with app.app_context():
            init_db()
            db = get_db()
            for name in ("owner_a", "owner_b"):
                db.execute("INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
                           (name, hash_password(PASSWORD), utcnow_str()))
            db.commit()
        self.owner = csrf_client(app)
        self.guest = csrf_client(app)
        self.assertEqual(self.owner.post("/login", data={"username": "owner_a", "password": PASSWORD}).status_code, 302)

    def rows(self, query, args=()):
        with app.app_context():
            return get_db().execute(query, args).fetchall()

    def share(self, name, data, recipient="Synthetic Recipient"):
        response = self.owner.post("/upload", data={"document": (io.BytesIO(data), name)},
                                   content_type="multipart/form-data")
        self.assertEqual(response.status_code, 302)
        doc = self.rows("SELECT * FROM documents WHERE original_name = ?", (name,))[0]
        path = f"/documents/{doc['id']}/share"
        nonce = re.search(rb'name="form_nonce"\s+value="([^"]+)"', self.owner.get(path).data).group(1).decode()
        result = self.owner.post(path, data={"recipient": recipient, "purpose": "University admission",
                                             "expiry": "24", "max_views": "1", "password": "", "form_nonce": nonce})
        self.assertEqual(result.status_code, 200)
        return doc, re.search(rb"/s/([A-Za-z0-9_-]{43})", result.data).group(1).decode()

    def receive(self, token):
        response = self.guest.get("/s/" + token)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "image/png")
        return response.data

    def trace(self, data, owner_id):
        with app.app_context():
            return trace_leak(FileStorage(stream=io.BytesIO(data), filename="leaked.png"), owner_id)

    def test_what_the_recipient_really_receives_traces_to_the_right_link_and_owner(self):
        for kind, name in (("PNG", "a.png"), ("JPEG", "b.jpg"), ("PDF", "c.pdf")):
            with self.subTest(source=kind):
                recipient = f"Recipient {kind}"
                doc, token = self.share(name, sample(kind), recipient)
                public_id = self.rows("SELECT public_id FROM links WHERE document_id = ?", (doc["id"],))[0]["public_id"]
                received = self.receive(token)
                self.assertEqual(self.trace(received, 1),
                                 {"status": "matched", "link_public_id": public_id, "recipient": recipient})
                self.assertEqual(self.trace(received, 2),
                                 {"status": "untraceable", "link_public_id": None, "recipient": None})

    def test_two_links_to_one_document_are_told_apart(self):
        doc, first = self.share("two.png", sample("PNG"), "First Person")
        path = f"/documents/{doc['id']}/share"
        nonce = re.search(rb'name="form_nonce"\s+value="([^"]+)"', self.owner.get(path).data).group(1).decode()
        second = re.search(rb"/s/([A-Za-z0-9_-]{43})", self.owner.post(path, data={
            "recipient": "Second Person", "purpose": "University admission", "expiry": "24", "max_views": "1",
            "password": "", "form_nonce": nonce}).data).group(1).decode()
        ids = {r["recipient"]: r["public_id"] for r in self.rows("SELECT recipient, public_id FROM links")}
        for token, person in ((first, "First Person"), (second, "Second Person")):
            result = self.trace(self.receive(token), 1)
            self.assertEqual((result["status"], result["recipient"], result["link_public_id"]),
                             ("matched", person, ids[person]))

    def test_screenshot_style_changes_lose_the_mark(self):
        _, token = self.share("shot.png", sample("PNG"))
        received = self.receive(token)
        self.assertEqual(self.trace(received, 1)["status"], "matched")
        image = Image.open(io.BytesIO(received)).convert("RGB")
        for label, changed in (("resized", image.resize((600, 375))),
                               ("cropped", image.crop((0, 3, 640, 400)))):
            with self.subTest(change=label):
                out = io.BytesIO()
                changed.save(out, "PNG")
                self.assertEqual(self.trace(out.getvalue(), 1)["status"], "untraceable")
        jpeg = io.BytesIO()
        image.save(jpeg, "JPEG", quality=95)
        out = io.BytesIO()
        Image.open(io.BytesIO(jpeg.getvalue())).convert("RGB").save(out, "PNG")
        self.assertEqual(self.trace(out.getvalue(), 1)["status"], "untraceable")

    def test_deleting_the_document_makes_the_copy_untraceable(self):
        doc, token = self.share("gone.png", sample("PNG"))
        received = self.receive(token)
        self.assertEqual(self.trace(received, 1)["status"], "matched")
        response = self.owner.post(f"/documents/{doc['id']}/delete", data={"confirm": "yes"})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.trace(received, 1), {"status": "untraceable", "link_public_id": None, "recipient": None})

    def test_the_hidden_mark_carries_neither_the_token_nor_the_ip(self):
        import stego
        doc, token = self.share("clean.png", sample("PNG"))
        text = stego.extract(Image.open(io.BytesIO(self.receive(token))))
        self.assertNotIn(token, text)
        self.assertNotIn("127.0.0.1", text)
        self.assertNotIn("clean.png", text)
        public_id = self.rows("SELECT public_id FROM links WHERE document_id = ?", (doc["id"],))[0]["public_id"]
        self.assertEqual(text, f'{{"v":1,"link":"{public_id}","recipient":"Synthetic Recipient"}}')


if __name__ == "__main__":
    unittest.main()
