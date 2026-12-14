"""W3-P2-T3: leak tracing (leak_trace.py) and templates/leak_trace.html. Synthetic data only."""

import builtins
import io
import os
import re
import secrets
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from flask import Flask, render_template
from flask_wtf.csrf import CSRFProtect
from PIL import Image
from werkzeug.datastructures import FileStorage

import leak_trace
import stego
from db import close_db, get_db, init_db
from leak_trace import INVALID, MATCHED, UNTRACEABLE, trace_leak
from tests.test_stego import make_rgb
from tests.test_watermark import HAVE_PDFIUM, make_image, make_text_pdf
from watermark import apply_watermark

ROOT = Path(__file__).resolve().parents[1]
UNTRACED = {"status": UNTRACEABLE, "link_public_id": None, "recipient": None}
NOT_USABLE = {"status": INVALID, "link_public_id": None, "recipient": None}


def storage(data, name="leak.png"):
    return FileStorage(stream=io.BytesIO(data), filename=name)


def png_bytes(image, **kwargs):
    out = io.BytesIO()
    image.save(out, "PNG", **kwargs)
    return out.getvalue()


def watermark_info(link, recipient):
    return {"purpose": "Hostel admission", "recipient": recipient, "link_public_id": link,
            "viewed_at": "2026-12-12 10:00:00", "ip": "127.0.0.1"}


def shared_copy(link, recipient, source=None, mime="image/png"):
    """What a recipient really receives: the output of apply_watermark."""
    data = make_image("PNG", size=(640, 400)) if source is None else source
    return apply_watermark(data, mime, watermark_info(link, recipient))[0]


def forged_copy(link, recipient, seed=1):
    return png_bytes(stego.embed(make_rgb((96, 64), seed), stego.build_trace_payload(link, recipient)))


class _Patched:
    def __init__(self, patcher, value):
        self.patcher, self.value = patcher, value

    def __enter__(self):
        self.patcher.start()
        return self.value

    def __exit__(self, *exc):
        self.patcher.stop()
        return False


class TraceBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "t.db")
        self.app = Flask(__name__)
        self.app.config["DATABASE_PATH"] = self.path
        self.app.teardown_appcontext(close_db)
        with self.app.app_context():
            init_db()
            db = get_db()
            for user_id in (1, 2, 11):
                db.execute("INSERT INTO users (id, username, password_hash, created_at) VALUES (?, ?, 'x', 't')",
                           (user_id, f"user{user_id}"))
            for doc_id, owner in ((1, 1), (2, 2), (3, 11)):
                db.execute("INSERT INTO documents (id, owner_id, original_name, stored_name, mime, size_bytes, created_at) "
                           "VALUES (?, ?, 'f', ?, 'image/png', 1, 't')", (doc_id, owner, f"s{doc_id}"))
            db.commit()
        self.add_link(1, "A7F3C1", "Hostel Alpha")
        self.add_link(1, "B8E4D2", "Bank Beta")
        self.add_link(2, "C9F5E3", "Hostel Alpha")          # another owner, SAME recipient name
        self.add_link(3, "D0A6F4", "Eleven Ltd")

    def add_link(self, document_id, public_id, recipient):
        with self.app.app_context():
            db = get_db()
            db.execute("INSERT INTO links (public_id, document_id, token_hash, recipient, purpose, expires_at, "
                       "max_views, created_at) VALUES (?, ?, ?, ?, 'Other', 't', 1, 't')",
                       (public_id, document_id, "h" + public_id, recipient))
            db.commit()

    def delete_link(self, public_id):
        with self.app.app_context():
            db = get_db()
            db.execute("DELETE FROM links WHERE public_id = ?", (public_id,))
            db.commit()

    def trace(self, data, owner_id=1, name="leak.png"):
        with self.app.app_context():
            return trace_leak(storage(data, name), owner_id)

    def dump(self):
        con = sqlite3.connect(self.path)
        try:
            return {t: con.execute(f"SELECT * FROM {t} ORDER BY 1").fetchall()
                    for t in ("users", "documents", "links", "audit_log")}
        finally:
            con.close()


class InterfaceTests(unittest.TestCase):
    def test_signature_and_statuses_match_the_contract(self):
        import inspect
        self.assertEqual(list(inspect.signature(trace_leak).parameters), ["file_storage", "owner_id"])
        self.assertEqual((MATCHED, UNTRACEABLE, INVALID), ("matched", "untraceable", "invalid"))
        self.assertEqual(leak_trace.MAX_UPLOAD_BYTES, 5 * 1024 * 1024)

    def test_owner_id_must_be_an_integer_even_before_the_file_is_looked_at(self):
        for bad in (None, True, "1", 1.0, b"1", [1]):
            with self.subTest(owner=bad):
                with self.assertRaises(TypeError):
                    trace_leak(None, bad)


class MatchTests(TraceBase):
    def test_a_real_shared_copy_traces_to_the_owner_link_and_recipient(self):
        self.assertEqual(self.trace(shared_copy("A7F3C1", "Hostel Alpha")),
                         {"status": MATCHED, "link_public_id": "A7F3C1", "recipient": "Hostel Alpha"})

    def test_result_has_exactly_the_three_contract_keys(self):
        result = self.trace(shared_copy("B8E4D2", "Bank Beta"))
        self.assertEqual(set(result), {"status", "link_public_id", "recipient"})
        self.assertEqual((result["link_public_id"], result["recipient"]), ("B8E4D2", "Bank Beta"))

    def test_png_jpeg_and_pdf_sources_all_trace(self):
        sources = [(make_image("PNG"), "image/png"), (make_image("JPEG"), "image/jpeg")]
        if HAVE_PDFIUM:
            sources.append((make_text_pdf(), "application/pdf"))
        for data, mime in sources:
            with self.subTest(mime=mime):
                result = self.trace(shared_copy("A7F3C1", "Hostel Alpha", data, mime))
                self.assertEqual(result["status"], MATCHED)

    def test_lossless_copies_still_trace(self):
        marked = Image.open(io.BytesIO(shared_copy("A7F3C1", "Hostel Alpha")))
        for label, data in (("recompressed", png_bytes(marked, compress_level=9, optimize=True)),
                            ("rgba copy", png_bytes(marked.convert("RGBA"))),
                            ("metadata added", png_bytes(marked, dpi=(300, 300)))):
            with self.subTest(copy=label):
                self.assertEqual(self.trace(data)["status"], MATCHED)

    def test_the_file_name_is_never_used(self):
        data = shared_copy("A7F3C1", "Hostel Alpha")
        for name in ("leak.jpg", "", None, "../../etc/passwd", "C:\\x\\y.png", "a" * 500, "x\x00.png"):
            with self.subTest(name=name):
                self.assertEqual(self.trace(data, name=name)["status"], MATCHED)

    def test_unicode_and_quoted_recipients_match_exactly(self):
        for index, recipient in enumerate(("Z\u00fcrich B\u00fcro", '"Quoted" & <b>', "\u5f20\u4f1f", "\U0001f600 Smith")):
            link = f"E{index}0000"
            self.add_link(1, link, recipient)
            with self.subTest(recipient=recipient):
                self.assertEqual(self.trace(forged_copy(link, recipient)),
                                 {"status": MATCHED, "link_public_id": link, "recipient": recipient})

    def test_a_trace_changes_nothing_in_the_database(self):
        before = self.dump()
        self.trace(shared_copy("A7F3C1", "Hostel Alpha"))
        self.trace(forged_copy("A7F3C1", "nobody"))
        self.trace(b"junk")
        self.assertEqual(self.dump(), before)


class OwnerScopeTests(TraceBase):
    def test_another_owner_gets_nothing_not_even_a_hint(self):
        data = shared_copy("A7F3C1", "Hostel Alpha")
        self.assertEqual(self.trace(data, 1)["status"], MATCHED)                 # reason check
        for other in (2, 11, 3, 999, 0, -1):
            with self.subTest(owner=other):
                self.assertEqual(self.trace(data, other), UNTRACED)

    def test_the_answer_for_a_foreign_link_equals_the_answer_for_an_unknown_link(self):
        foreign = self.trace(forged_copy("C9F5E3", "Hostel Alpha"), 1)            # exists, belongs to owner 2
        unknown = self.trace(forged_copy("FFFFFF", "Hostel Alpha"), 1)            # does not exist
        self.assertEqual(foreign, unknown)
        self.assertEqual(foreign, UNTRACED)

    def test_same_recipient_name_under_another_owner_does_not_cross_over(self):
        self.assertEqual(self.trace(forged_copy("C9F5E3", "Hostel Alpha"), 2)["link_public_id"], "C9F5E3")
        self.assertEqual(self.trace(forged_copy("C9F5E3", "Hostel Alpha"), 1), UNTRACED)
        self.assertEqual(self.trace(forged_copy("A7F3C1", "Hostel Alpha"), 2), UNTRACED)

    def test_owner_one_is_not_owner_eleven(self):
        self.assertEqual(self.trace(forged_copy("D0A6F4", "Eleven Ltd"), 11)["status"], MATCHED)
        self.assertEqual(self.trace(forged_copy("D0A6F4", "Eleven Ltd"), 1), UNTRACED)

    def test_recipient_must_equal_the_stored_value_exactly(self):
        self.assertEqual(self.trace(forged_copy("A7F3C1", "Hostel Alpha"))["status"], MATCHED)
        for wrong in ("hostel alpha", "HOSTEL ALPHA", "Hostel Alpha ", " Hostel Alpha", "Hostel  Alpha",
                      "Hostel Alph", "\uff28ostel Alpha", "Hostel Alpha%", "Hostel_Alpha", "Bank Beta"):
            with self.subTest(recipient=wrong):
                self.assertEqual(self.trace(forged_copy("A7F3C1", wrong)), UNTRACED)

    def test_sql_text_in_the_recipient_is_data_only(self):
        hostile = "x' OR '1'='1"
        self.assertEqual(self.trace(forged_copy("A7F3C1", hostile)), UNTRACED)
        self.add_link(1, "AAAAAA", hostile)                                       # stored exactly: matches itself only
        self.assertEqual(self.trace(forged_copy("AAAAAA", hostile))["recipient"], hostile)
        self.assertEqual(self.trace(forged_copy("A7F3C1", "%")), UNTRACED)

    def test_deleted_links_and_documents_cannot_be_resolved(self):
        data = shared_copy("B8E4D2", "Bank Beta")
        self.assertEqual(self.trace(data)["status"], MATCHED)
        self.delete_link("B8E4D2")
        self.assertEqual(self.trace(data), UNTRACED)
        with self.app.app_context():                                              # whole document gone, as in the app
            db = get_db()
            db.execute("DELETE FROM links WHERE document_id = 1")
            db.execute("DELETE FROM documents WHERE id = 1")
            db.commit()
        self.assertEqual(self.trace(shared_copy("A7F3C1", "Hostel Alpha")), UNTRACED)

    def test_a_reused_public_id_needs_the_same_owner_and_recipient(self):
        data = shared_copy("B8E4D2", "Bank Beta")
        self.delete_link("B8E4D2")
        self.add_link(2, "B8E4D2", "Someone Else")                                # ID reused by owner 2
        self.assertEqual(self.trace(data, 1), UNTRACED)
        self.assertEqual(self.trace(data, 2), UNTRACED)                           # recipient differs

    def test_limitation_a_reused_id_with_the_same_owner_and_recipient_is_a_candidate_match(self):
        data = shared_copy("B8E4D2", "Bank Beta")
        self.delete_link("B8E4D2")
        self.add_link(1, "B8E4D2", "Bank Beta")                                   # a different, newer link
        self.assertEqual(self.trace(data)["status"], MATCHED)                     # stated limit: candidate, not proof

    def test_limitation_the_mark_can_be_forged_by_someone_who_knows_the_format(self):
        forged = forged_copy("A7F3C1", "Hostel Alpha", seed=99)                  # never came from the app
        self.assertEqual(self.trace(forged)["status"], MATCHED)


class UntraceableTests(TraceBase):
    def test_every_kind_of_missing_or_broken_mark_gives_the_same_untraceable_answer(self):
        marked = Image.open(io.BytesIO(shared_copy("A7F3C1", "Hostel Alpha"))).convert("RGB")
        self.assertEqual(self.trace(png_bytes(marked))["status"], MATCHED)        # reason check for the cases below
        base = make_rgb((96, 64), 5)
        buffer = io.BytesIO()
        marked.convert("RGB").save(buffer, "JPEG", quality=90)
        from tests.test_stego import build_frame, flip_lsb, write_frame
        good = stego.embed(base, stego.build_trace_payload("A7F3C1", "Hostel Alpha"))
        payloads = {
            "extra key": b'{"v":1,"link":"A7F3C1","recipient":"Hostel Alpha","ip":"1.1.1.1"}',
            "wrong version": b'{"v":2,"link":"A7F3C1","recipient":"Hostel Alpha"}',
            "lowercase link": b'{"v":1,"link":"a7f3c1","recipient":"Hostel Alpha"}',
            "not json": b"Hostel Alpha",
            "spaced json": b'{"v": 1,"link":"A7F3C1","recipient":"Hostel Alpha"}',
            "empty recipient": b'{"v":1,"link":"A7F3C1","recipient":""}',
        }
        cases = {
            "no mark at all": png_bytes(base),
            "plain white png": png_bytes(Image.new("RGB", (64, 64), "white")),
            "bad crc": png_bytes(flip_lsb(good, 60)),
            "wrong magic (valid crc)": png_bytes(write_frame(base, build_frame(b"{}", magic=b"SDD2"))),
            "jpeg recompressed": png_bytes(Image.open(io.BytesIO(buffer.getvalue())).convert("RGB")),
            "resized": png_bytes(marked.resize((600, 375))),
            "top rows cropped": png_bytes(marked.crop((0, 2, 640, 400))),
            "greyscale": png_bytes(marked.convert("L")),
            "palette": png_bytes(marked.convert("P")),
            "rgba without mark": png_bytes(base.convert("RGBA")),
        }
        for label, payload in payloads.items():
            cases[f"schema: {label}"] = png_bytes(write_frame(base, build_frame(payload)))
        for label, data in cases.items():
            with self.subTest(case=label):
                self.assertEqual(self.trace(data), UNTRACED)

    def test_an_image_too_small_to_hold_a_mark_is_untraceable_not_invalid(self):
        for size in ((1, 1), (3, 3), (4, 4)):
            with self.subTest(size=size):
                self.assertEqual(self.trace(png_bytes(Image.new("RGB", size))), UNTRACED)


class InvalidUploadTests(TraceBase):
    def setUp(self):
        super().setUp()
        self.good = shared_copy("A7F3C1", "Hostel Alpha")

    @staticmethod
    def decode_calls():
        """Records every pixel decode (Image.load) while still performing it.

        A mock that RAISES would be swallowed by leak_trace's own error handling and look like
        a correct rejection, so the test counts calls instead.
        """
        calls = []
        real = Image.Image.load

        def spy(self, *args, **kwargs):
            calls.append(1)
            return real(self, *args, **kwargs)

        return _Patched(mock.patch.object(Image.Image, "load", spy), calls)

    def test_everything_that_is_not_a_png_is_invalid(self):
        jpeg = io.BytesIO()
        make_rgb((64, 64)).save(jpeg, "JPEG")
        gif = io.BytesIO()
        make_rgb((64, 64)).convert("P").save(gif, "GIF")
        cases = {"empty": b"", "text": b"hello", "jpeg named png": jpeg.getvalue(), "gif": gif.getvalue(),
                 "pdf": make_text_pdf() if HAVE_PDFIUM else b"%PDF-1.4\n", "signature only": b"\x89PNG\r\n\x1a\n",
                 "truncated png": self.good[: len(self.good) // 2], "html": b"<html><script>alert(1)</script>",
                 "png signature then junk": b"\x89PNG\r\n\x1a\n" + b"junk" * 50}
        self.assertEqual(self.trace(self.good)["status"], MATCHED)                # reason check
        for label, data in cases.items():
            with self.subTest(case=label):
                self.assertEqual(self.trace(data), NOT_USABLE)

    def test_a_corrupted_png_is_invalid(self):
        broken = bytearray(self.good)
        for position in range(len(broken) // 2, len(broken) // 2 + 40):
            broken[position] ^= 0xFF
        self.assertEqual(self.trace(bytes(broken)), NOT_USABLE)

    def test_missing_or_unreadable_uploads_are_invalid(self):
        with self.app.app_context():
            self.assertEqual(trace_leak(None, 1), NOT_USABLE)
            for bad in (object(), "string", b"bytes", 5):
                with self.subTest(kind=type(bad).__name__):
                    self.assertEqual(trace_leak(bad, 1), NOT_USABLE)

            class Broken:
                def read(self, *args):
                    raise OSError("boom")

            class WrongType:
                def read(self, *args):
                    return "not bytes"

            self.assertEqual(trace_leak(Broken(), 1), NOT_USABLE)
            self.assertEqual(trace_leak(WrongType(), 1), NOT_USABLE)

    def test_size_limit_is_the_reason_for_rejecting_a_large_file(self):
        self.assertEqual(self.trace(self.good)["status"], MATCHED)
        with mock.patch.object(leak_trace, "MAX_UPLOAD_BYTES", len(self.good) - 1):
            self.assertEqual(self.trace(self.good), NOT_USABLE)
        with mock.patch.object(leak_trace, "MAX_UPLOAD_BYTES", len(self.good)):
            self.assertEqual(self.trace(self.good)["status"], MATCHED)            # exactly at the limit is allowed

    def test_only_one_byte_more_than_the_limit_is_ever_read(self):
        reads = []

        class Spy(io.BytesIO):
            def read(self, size=-1):
                reads.append(size)
                return super().read(size)

        with self.app.app_context():
            trace_leak(FileStorage(stream=Spy(self.good), filename="x.png"), 1)
        self.assertEqual(reads, [leak_trace.MAX_UPLOAD_BYTES + 1])

    def test_dimension_limits_are_enforced_from_the_header_before_decoding(self):
        too_wide = png_bytes(Image.new("1", (10_001, 1)))          # built BEFORE load() is patched
        too_tall = png_bytes(Image.new("1", (1, 10_001)))
        at_limit = png_bytes(Image.new("1", (10_000, 1)))
        with self.decode_calls() as calls:
            self.assertEqual(self.trace(too_wide), NOT_USABLE)
            self.assertEqual(self.trace(too_tall), NOT_USABLE)
        self.assertEqual(calls, [])                                               # rejected from the header alone
        with self.decode_calls() as calls:
            self.assertEqual(self.trace(at_limit), UNTRACED)                      # exactly at the limit
        self.assertGreater(len(calls), 0)                                        # ... and that one WAS decoded

    def test_pixel_limit_is_enforced_from_the_header(self):
        exactly, over = png_bytes(Image.new("RGB", (10, 10))), png_bytes(Image.new("RGB", (101, 1)))
        with mock.patch.object(leak_trace, "MAX_PIXELS", 100):
            with self.decode_calls() as calls:
                self.assertEqual(self.trace(exactly), UNTRACED)
            self.assertGreater(len(calls), 0)
            with self.decode_calls() as calls:
                self.assertEqual(self.trace(over), NOT_USABLE)
            self.assertEqual(calls, [])                                           # rejected from the header alone

    def test_invalid_uploads_never_touch_the_database(self):
        with mock.patch.object(leak_trace, "get_db", side_effect=AssertionError("database used")):
            with self.app.app_context():
                for data in (b"", b"junk", self.good[:100]):
                    self.assertEqual(trace_leak(storage(data), 1), NOT_USABLE)
                self.assertEqual(trace_leak(None, 1), NOT_USABLE)


class NoSideEffectTests(TraceBase):
    def test_nothing_is_written_to_disk_and_no_temp_file_is_made(self):
        data = shared_copy("A7F3C1", "Hostel Alpha")
        real_open = builtins.open

        def guarded(file, mode="r", *args, **kwargs):
            if any(flag in str(mode) for flag in "wax+"):
                raise AssertionError(f"write attempt: {file!r}")
            return real_open(file, mode, *args, **kwargs)

        def forbidden(*args, **kwargs):
            raise AssertionError("temporary file requested")

        before = sorted(os.listdir(self.tmp.name)), sorted(os.listdir(tempfile.gettempdir())), sorted(os.listdir("."))
        with mock.patch.object(builtins, "open", guarded), mock.patch.object(tempfile, "mkstemp", forbidden), \
                mock.patch.object(tempfile, "NamedTemporaryFile", forbidden), \
                mock.patch.object(tempfile, "TemporaryFile", forbidden):
            self.assertEqual(self.trace(data)["status"], MATCHED)
            self.assertEqual(self.trace(b"junk"), NOT_USABLE)
        after = sorted(os.listdir(self.tmp.name)), sorted(os.listdir(tempfile.gettempdir())), sorted(os.listdir("."))
        self.assertEqual(after, before)

    def test_nothing_is_logged(self):
        data = shared_copy("A7F3C1", "Hostel Alpha")
        import logging
        records = []

        class Collect(logging.Handler):
            def emit(self, record):
                records.append(record)

        handler, root = Collect(level=logging.DEBUG), logging.getLogger()
        old_level = root.level
        root.addHandler(handler)
        root.setLevel(logging.DEBUG)
        try:
            self.trace(data)
            self.trace(b"junk")
            self.trace(forged_copy("C9F5E3", "Hostel Alpha"))
        finally:
            root.removeHandler(handler)
            root.setLevel(old_level)
        # Pillow's own DEBUG lines (chunk names and sizes) are library internals; nothing else may log.
        ours = [(r.name, r.getMessage()) for r in records if not r.name.startswith("PIL.")]
        self.assertEqual(ours, [])
        for record in records:
            self.assertNotIn("Hostel", record.getMessage())
            self.assertNotIn("A7F3C1", record.getMessage())

    def test_the_source_never_uses_logging_or_print(self):
        source = (ROOT / "leak_trace.py").read_text(encoding="utf-8")
        for forbidden in ("logging", "logger", "print(", "log_event", ".save(", "tempfile"):
            self.assertNotIn(forbidden, source)
        self.assertIsNone(re.search(r"(?<![.\w])open\(", source))                  # no builtin open()

    def test_the_uploaded_stream_is_not_modified(self):
        data = shared_copy("A7F3C1", "Hostel Alpha")
        stream = io.BytesIO(data)
        with self.app.app_context():
            trace_leak(FileStorage(stream=stream, filename="x.png"), 1)
        self.assertEqual(stream.getvalue(), data)


class LeakTraceTemplateTests(unittest.TestCase):
    """templates/leak_trace.html: extends base, carries the CSRF token, escapes every value."""

    def setUp(self):
        self.app = Flask("leak_template_test", root_path=str(ROOT))
        self.app.config["SECRET_KEY"] = secrets.token_hex(16)
        CSRFProtect(self.app)

        @self.app.route("/")
        def home():  # base.html links to it
            return ""

    def render(self, result=None):
        with self.app.test_request_context("/"):
            return render_template("leak_trace.html", result=result)

    @staticmethod
    def result(status, link=None, recipient=None):
        return {"status": status, "link_public_id": link, "recipient": recipient}

    def test_form_is_csrf_protected_multipart_and_uses_the_agreed_field(self):
        html = self.render()
        self.assertIn("Secure Document Drop", html)                              # extends base.html
        self.assertRegex(html, r'<form[^>]*method="POST"')
        self.assertRegex(html, r'<form[^>]*action="/leak-trace"')
        self.assertRegex(html, r'<form[^>]*enctype="multipart/form-data"')
        self.assertRegex(html, r'name="csrf_token"\s+value="[^"]{20,}"')
        self.assertRegex(html, r'<input[^>]*type="file"[^>]*name="document"')
        self.assertNotIn("trace-result", html)

    def test_every_post_form_on_the_page_includes_the_token(self):
        with self.app.test_request_context("/"):
            from flask import session
            session["user_id"] = 1                                               # logged-in nav adds the logout form
            html = render_template("leak_trace.html", result=None)
        forms = re.findall(r"<form.*?</form>", html, flags=re.S | re.I)
        self.assertGreaterEqual(len(forms), 2)
        for form in forms:
            self.assertIn('name="csrf_token"', form)

    def test_matched_result_shows_the_candidate_and_the_caveat(self):
        html = self.render(self.result("matched", "A7F3C1", "Hostel Alpha"))
        self.assertIn("#A7F3C1", html)
        self.assertIn("Hostel Alpha", html)
        self.assertIn("candidate match", html.lower())
        self.assertIn("not proof", html)

    def test_untraceable_result_shows_no_details_and_the_limitation(self):
        html = self.render(self.result("untraceable"))
        self.assertIn("No match found", html)
        self.assertIn("does not show who the file came from", html)
        self.assertNotIn("None", html)
        self.assertNotIn("Candidate match", html)

    def test_invalid_and_unknown_status_show_the_generic_error(self):
        for status in ("invalid", "bogus", ""):
            with self.subTest(status=status):
                html = self.render(self.result(status))
                self.assertIn("File could not be checked", html)
                self.assertNotIn("Candidate match", html)

    def test_hostile_values_are_escaped(self):
        payload = "<script>alert(1)</script>"
        html = self.render(self.result("matched", payload, payload))
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
        html = self.render(self.result("matched", "A7F3C1", '"><img src=x onerror=alert(1)>'))
        self.assertNotIn("<img src=x", html)
        self.assertIn("&#34;&gt;&lt;img src=x onerror=alert(1)&gt;", html)

    def test_template_has_no_inline_script_handlers_or_disabled_escaping(self):
        source = (ROOT / "templates" / "leak_trace.html").read_text(encoding="utf-8")
        for forbidden in ("|safe", "| safe", "autoescape", "Markup", "<script", "javascript:"):
            self.assertNotIn(forbidden, source)
        self.assertIsNone(re.search(r"\son[a-z]+\s*=", source, flags=re.I))
        self.assertIn("{% include '_csrf.html' %}", source)
        self.assertIn('{% extends "base.html" %}', source)


if __name__ == "__main__":
    unittest.main()
