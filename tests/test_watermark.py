"""W2-P2-T1: visible watermark. Synthetic images and PDFs only; nothing is written to disk."""

import builtins
import copy
import hashlib
import io
import os
import shutil
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

from PIL import Image, ImageChops, ImageDraw
from pypdf import PdfWriter

import watermark
from watermark import WatermarkError, apply_watermark

try:  # imported up front so the lazy import inside watermark.py cannot touch files mid-test
    import pypdfium2  # noqa: F401
    HAVE_PDFIUM = True
except ImportError:  # pragma: no cover
    HAVE_PDFIUM = False

INFO = {
    "purpose": "Hostel admission",
    "recipient": "Test Hostel Lahore",
    "link_public_id": "A7F3C1",
    "viewed_at": "2026-12-08 10:15:00",
    "ip": "127.0.0.1",
}


def info(**overrides):
    data = dict(INFO)
    data.update(overrides)
    return data


def make_image(fmt="PNG", size=(640, 400), mode="RGB", color=None, exif=None):
    if color is None:
        color = {"RGB": (235, 235, 230), "RGBA": (235, 235, 230, 255), "LA": (200, 255),
                 "CMYK": (10, 10, 10, 10)}.get(mode, 200)
    image = Image.new(mode, size, color)
    if mode in ("RGB", "RGBA") and min(size) > 80:
        draw = ImageDraw.Draw(image)
        draw.rectangle((30, 30, size[0] // 2, size[1] // 2), outline=(0, 0, 0), width=3)
    out = io.BytesIO()
    kwargs = {"exif": exif} if exif is not None else {}
    image.save(out, fmt, **kwargs)
    return out.getvalue()


def make_pdf(pages=((300, 400),)):
    writer = PdfWriter()
    for width, height in pages:
        writer.add_blank_page(width=width, height=height)
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()


def make_text_pdf():
    base = Image.new("RGB", (595, 842), "white")
    ImageDraw.Draw(base).text((60, 60), "SYNTHETIC STATEMENT", fill="black")
    out = io.BytesIO()
    base.save(out, "PDF")
    return out.getvalue()


def decode(png_bytes):
    image = Image.open(io.BytesIO(png_bytes))
    image.load()
    return image


def differing_pixels(a, b):
    """Number of pixels that differ between two same-sized images (no deprecated getdata)."""
    diff = ImageChops.difference(a.convert("RGB"), b.convert("RGB")).convert("L")
    return sum(diff.histogram()[1:])


def changed_fraction(before, after, box):
    """Share of pixels inside box that differ between two same-sized images."""
    a, b = before.crop(box), after.crop(box)
    return differing_pixels(a, b) / (a.width * a.height)


class OutputContractTests(unittest.TestCase):
    def test_png_in_png_out(self):
        out, mime = apply_watermark(make_image("PNG"), "image/png", INFO)
        self.assertIsInstance(out, bytes)
        self.assertEqual(mime, "image/png")
        self.assertTrue(out.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertEqual(decode(out).size, (640, 400))

    def test_jpeg_in_png_out(self):
        out, mime = apply_watermark(make_image("JPEG"), "image/jpeg", INFO)
        self.assertEqual(mime, "image/png")
        self.assertEqual(decode(out).format, "PNG")

    @unittest.skipUnless(HAVE_PDFIUM, "pypdfium2 not installed")
    def test_pdf_in_png_out(self):
        out, mime = apply_watermark(make_text_pdf(), "application/pdf", INFO)
        self.assertEqual(mime, "image/png")
        self.assertEqual(decode(out).format, "PNG")

    def test_output_is_deterministic(self):
        data = make_image("PNG")
        self.assertEqual(apply_watermark(data, "image/png", INFO), apply_watermark(data, "image/png", INFO))

    def test_return_value_is_a_two_tuple(self):
        result = apply_watermark(make_image("PNG"), "image/png", INFO)
        self.assertIsInstance(result, tuple)
        self.assertEqual(len(result), 2)

    def test_required_keys_constant_matches_contract(self):
        self.assertEqual(watermark.REQUIRED_INFO_KEYS,
                         ("purpose", "recipient", "link_public_id", "viewed_at", "ip"))


class VisibleContentTests(unittest.TestCase):
    def setUp(self):
        self.data = make_image("PNG", size=(900, 600))
        self.base = Image.open(io.BytesIO(self.data)).convert("RGB")

    def test_text_lines_contain_every_required_visible_field(self):
        lines = watermark._watermark_lines(INFO)
        self.assertEqual(lines, ["FOR HOSTEL ADMISSION ONLY",
                                 "Issued to: Test Hostel Lahore",
                                 "Link #A7F3C1",
                                 "Viewed (UTC): 2026-12-08 10:15:00",
                                 "Viewer IP: 127.0.0.1"])

    def test_watermark_covers_every_part_of_the_page(self):
        marked = decode(apply_watermark(self.data, "image/png", INFO)[0])
        w, h = self.base.size
        for name, box in {
            "top-left": (0, 0, w // 2, h // 2), "top-right": (w // 2, 0, w, h // 2),
            "bottom-left": (0, h // 2, w // 2, h), "bottom-right": (w // 2, h // 2, w, h),
        }.items():
            with self.subTest(quadrant=name):
                self.assertGreater(changed_fraction(self.base, marked, box), 0.01)

    def test_original_content_is_still_recognisable(self):
        marked = decode(apply_watermark(self.data, "image/png", INFO)[0])
        self.assertLess(changed_fraction(self.base, marked, (0, 0, *self.base.size)), 0.5)

    def test_each_visible_field_changes_the_output(self):
        reference = apply_watermark(self.data, "image/png", INFO)[0]
        for key, value in (("purpose", "Job application"), ("recipient", "Other Person"),
                           ("link_public_id", "FFFFFF"), ("viewed_at", "2027-01-01 00:00:00"),
                           ("ip", "203.0.113.9")):
            with self.subTest(field=key):
                self.assertNotEqual(apply_watermark(self.data, "image/png", info(**{key: value}))[0], reference)

    def test_ip_and_utc_view_time_are_visible_per_view(self):
        reference = apply_watermark(self.data, "image/png", INFO)[0]
        changed_ip = apply_watermark(self.data, "image/png", info(ip="203.0.113.9"))[0]
        changed_time = apply_watermark(self.data, "image/png", info(viewed_at="2027-01-01 00:00:00"))[0]
        self.assertNotEqual(changed_ip, reference)
        self.assertNotEqual(changed_time, reference)

    @unittest.skipUnless(shutil.which("tesseract"), "tesseract not installed (optional OCR check)")
    def test_ocr_can_read_purpose_recipient_and_public_id(self):
        marked = decode(apply_watermark(make_image("PNG", size=(1200, 800)), "image/png", INFO)[0])
        straight = marked.convert("L").rotate(-30, expand=True, resample=Image.Resampling.BICUBIC, fillcolor=255)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ocr.png")
            straight.save(path)
            text = subprocess.run(["tesseract", path, "-", "--psm", "11"],
                                  capture_output=True, text=True, timeout=120).stdout
        for expected in ("HOSTEL ADMISSION ONLY", "Test Hostel Lahore", "A7F3C1"):
            self.assertIn(expected, text)

    def test_extra_info_keys_never_reach_the_output(self):
        plain = apply_watermark(self.data, "image/png", INFO)[0]
        extra = info(token="SECRET-TOKEN-VALUE", original_name="passport_scan.png", password_hash="$2b$12$x")
        self.assertEqual(apply_watermark(self.data, "image/png", extra)[0], plain)

    def test_hostile_text_is_neutralised(self):
        hostile = "Eve\u202e\u200b\x00\n\r\tName" + "A" * 500
        lines = watermark._watermark_lines(
            info(recipient=hostile, purpose="X\u202eY\x00" + "B" * 500,
                 ip="203.0.113.9\u202e\n" + "1" * 500)
        )
        for line in lines:
            self.assertTrue(all(c.isprintable() for c in line), repr(line))
            self.assertNotIn("\u202e", line)
            self.assertLessEqual(len(line), 90)
        # Week 3: the hidden mark must equal the stored recipient, which is at most 60
        # characters (links.py), so the render check uses a hostile value within that limit.
        # Longer values are rejected, see tests/test_watermark_hidden.py.
        out = apply_watermark(self.data, "image/png", info(recipient=hostile[:40]))[0]
        self.assertEqual(decode(out).size, self.base.size)

    def test_unicode_and_emoji_names_do_not_crash(self):
        for name in ("\u0639\u062b\u0645\u0627\u0646 \u062e\u0627\u0646", "Z\u00fcrich B\u00fcro", "\U0001f600 Smith", "\u5f20\u4f1f"):
            with self.subTest(name=name):
                self.assertEqual(apply_watermark(self.data, "image/png", info(recipient=name))[1], "image/png")


class InputSafetyTests(unittest.TestCase):
    def setUp(self):
        self.png = make_image("PNG")

    def assertRejected(self, data, mime, meta=INFO, why=""):
        """Must raise WatermarkError AND for the stated reason (a regex on the message)."""
        with self.assertRaisesRegex(WatermarkError, why):
            apply_watermark(data, mime, meta)

    def test_unsupported_mime_types(self):
        for mime in ("image/gif", "image/webp", "text/html", "application/octet-stream",
                     "IMAGE/PNG", "image/png ", "", None, 5):
            with self.subTest(mime=mime):
                self.assertRejected(self.png, mime, why="unsupported document type")

    def test_data_must_be_non_empty_bytes(self):
        for bad in (b"", None, "text", bytearray(self.png), memoryview(self.png), 123):
            with self.subTest(kind=type(bad).__name__):
                self.assertRejected(bad, "image/png", why="data must be bytes|data size")

    def test_oversize_input_is_rejected(self):
        self.assertRejected(b"\x89PNG\r\n\x1a\n" + b"0" * (watermark.MAX_INPUT_BYTES + 1), "image/png", why="data size")

    def test_corrupt_and_mismatched_images_are_rejected(self):
        jpeg = make_image("JPEG")
        for name, data, mime in (
            ("garbage png", b"not an image at all", "image/png"),
            ("truncated png", self.png[: len(self.png) // 2], "image/png"),
            ("garbage jpeg", b"\xff\xd8\xff" + b"junk" * 50, "image/jpeg"),
            ("jpeg labelled png", jpeg, "image/png"),
            ("png labelled jpeg", self.png, "image/jpeg"),
            ("png labelled pdf", self.png, "application/pdf"),
            ("html labelled png", b"<html><script>alert(1)</script></html>", "image/png"),
        ):
            with self.subTest(case=name):
                self.assertRejected(data, mime, why="could not be (decoded|rendered)")

    def test_failure_never_returns_the_original_bytes(self):
        for data, mime in ((b"junk", "image/png"), (self.png, "image/jpeg")):
            try:
                result = apply_watermark(data, mime, INFO)
            except WatermarkError:
                continue
            self.fail(f"returned {type(result)} instead of raising")

    def test_info_must_be_a_complete_dict_of_strings(self):
        self.assertRejected(self.png, "image/png", None, why="info must be a dict")
        self.assertRejected(self.png, "image/png", ["purpose"], why="info must be a dict")
        self.assertRejected(self.png, "image/png", {}, why="missing required keys")
        for key in watermark.REQUIRED_INFO_KEYS:
            with self.subTest(missing=key):
                partial = {k: v for k, v in INFO.items() if k != key}
                self.assertRejected(self.png, "image/png", partial, why="missing required keys")
            for bad in (None, 5, b"x", ["x"]):
                with self.subTest(key=key, value=bad):
                    self.assertRejected(self.png, "image/png", info(**{key: bad}), why="must be a string")

    def test_blank_visible_fields_are_rejected(self):
        for key in ("purpose", "recipient", "link_public_id", "viewed_at", "ip"):
            for blank in ("", "   ", "\u200b\u202e", "\n\t"):
                with self.subTest(key=key, blank=blank):
                    self.assertRejected(self.png, "image/png", info(**{key: blank}), why="must not be empty")

    def test_info_is_not_modified(self):
        meta = info(recipient="  Padded   Name  ")
        before = copy.deepcopy(meta)
        apply_watermark(self.png, "image/png", meta)
        self.assertEqual(meta, before)

    def test_input_bytes_are_not_modified(self):
        data = make_image("PNG")
        digest = hashlib.sha256(data).hexdigest()
        out, _ = apply_watermark(data, "image/png", INFO)
        self.assertEqual(hashlib.sha256(data).hexdigest(), digest)
        self.assertNotEqual(out, data)

    def test_small_images_are_enlarged_not_rejected(self):
        for size, expected in (((63, 200), (256, 813)), ((200, 63), (813, 256)), ((1, 1), (256, 256)),
                               ((10, 40), (256, 1024)), ((63, 63), (256, 256))):
            with self.subTest(size=size):
                out = decode(apply_watermark(make_image("PNG", size=size), "image/png", INFO)[0])
                self.assertEqual(out.size, expected)

    def test_images_at_the_threshold_are_not_resized(self):
        out = decode(apply_watermark(make_image("PNG", size=(64, 64)), "image/png", INFO)[0])
        self.assertEqual(out.size, (64, 64))

    def test_enlarged_image_carries_the_watermark_everywhere(self):
        out = decode(apply_watermark(make_image("PNG", size=(30, 30)), "image/png", INFO)[0])
        plain = Image.new("RGB", out.size, (235, 235, 230))
        self.assertGreater(changed_fraction(plain, out, (0, 0, *out.size)), 0.01)

    def test_enlarging_cannot_exceed_the_size_limits(self):
        # 40 x 9000 would become 256 x 57600 pixels: far past the 10,000 pixel side limit
        self.assertRejected(make_image("PNG", size=(40, 9000), mode="L"), "image/png", why="dimensions")

    def test_image_size_limits(self):
        self.assertRejected(make_image("PNG", size=(watermark.MAX_DIMENSION + 1, 64), mode="L"), "image/png", why="dimensions")
        # 5001 x 5001 = 25,010,001 pixels, one row over the 25,000,000 budget
        self.assertRejected(make_image("PNG", size=(5001, 5001), mode="L"), "image/png", why="dimensions")

    def test_pixel_budget_is_enforced_before_decoding(self):
        data = make_image("PNG", size=(5001, 5001), mode="L")
        with mock.patch.object(Image.Image, "load", side_effect=AssertionError("decoded")):
            with self.assertRaisesRegex(WatermarkError, "dimensions"):
                apply_watermark(data, "image/png", INFO)

    def test_largest_allowed_image_still_works(self):
        out, _ = apply_watermark(make_image("PNG", size=(4000, 3000), mode="L"), "image/png", INFO)
        self.assertEqual(decode(out).size, (4000, 3000))

    def test_tiling_has_a_resource_ceiling(self):
        with mock.patch.object(watermark, "MAX_TILES", 1):
            self.assertRejected(self.png, "image/png", why="resource limit")


class ImageHandlingTests(unittest.TestCase):
    def test_many_pixel_modes_are_supported(self):
        for mode, fmt in (("L", "PNG"), ("LA", "PNG"), ("P", "PNG"), ("RGBA", "PNG"),
                          ("I;16", "PNG"), ("CMYK", "JPEG"), ("L", "JPEG")):
            with self.subTest(mode=mode, fmt=fmt):
                data = make_image(fmt, size=(200, 200), mode=mode)
                mime = "image/png" if fmt == "PNG" else "image/jpeg"
                self.assertEqual(apply_watermark(data, mime, INFO)[1], "image/png")

    def test_transparent_pixels_cannot_hide_the_watermark(self):
        data = make_image("PNG", size=(400, 400), mode="RGBA", color=(0, 0, 0, 0))
        marked = decode(apply_watermark(data, "image/png", INFO)[0])
        self.assertEqual(marked.mode, "RGB")
        self.assertGreater(differing_pixels(marked, Image.new("RGB", marked.size, "white")), 1000)
        most_common = max(marked.getcolors(maxcolors=marked.width * marked.height))[1]
        self.assertEqual(most_common, (255, 255, 255))  # transparent areas became white, not black

    def test_exif_orientation_is_applied(self):
        exif = Image.Exif()
        exif[0x0112] = 6  # rotate 90 degrees clockwise when displayed
        data = make_image("JPEG", size=(320, 192), exif=exif)
        self.assertEqual(decode(apply_watermark(data, "image/jpeg", INFO)[0]).size, (192, 320))

    def test_no_metadata_is_carried_into_the_output(self):
        exif = Image.Exif()
        exif[0x010E] = "SECRET camera description"
        exif[0x013B] = "Secret Author"
        data = make_image("JPEG", exif=exif)
        self.assertIn(b"SECRET camera description", data)
        out = apply_watermark(data, "image/jpeg", INFO)[0]
        self.assertNotIn(b"SECRET camera description", out)
        self.assertNotIn(b"Secret Author", out)
        marked = decode(out)
        self.assertEqual(len(marked.getexif()), 0)
        self.assertNotIn("exif", marked.info)
        self.assertNotIn("icc_profile", marked.info)


@unittest.skipUnless(HAVE_PDFIUM, "pypdfium2 not installed")
class PdfTests(unittest.TestCase):
    def test_only_the_first_page_is_rendered(self):
        out = apply_watermark(make_pdf(((300, 400), (700, 700))), "application/pdf", INFO)[0]
        self.assertEqual(decode(out).size, (625, 834))  # 300 x 400 pt at 150 dpi, not the 700 pt page

    def test_render_size_is_bounded(self):
        out = apply_watermark(make_pdf(((2000, 2000),)), "application/pdf", INFO)[0]
        width, height = decode(out).size
        self.assertLessEqual(width * height, watermark.MAX_PDF_RENDER_PIXELS * 1.01)

    def test_absurd_page_sizes_are_rejected(self):
        for size in ((watermark.MAX_PDF_PAGE_POINTS + 1, 500), (500, watermark.MAX_PDF_PAGE_POINTS + 1)):
            with self.subTest(size=size):
                with self.assertRaisesRegex(WatermarkError, "page size"):
                    apply_watermark(make_pdf((size,)), "application/pdf", INFO)
        tiny = decode(apply_watermark(make_pdf(((10, 10),)), "application/pdf", INFO)[0])
        self.assertEqual(tiny.size, (256, 256))  # a 10 pt page is enlarged, not rejected

    def test_very_long_page_is_scaled_to_the_dimension_limit(self):
        out = apply_watermark(make_pdf(((14400, 400),)), "application/pdf", INFO)[0]
        self.assertLessEqual(max(decode(out).size), watermark.MAX_DIMENSION)

    def test_corrupt_and_page_less_pdfs_are_rejected(self):
        good = make_pdf()
        for name, data in (("garbage", b"%PDF-1.4\nnot really"), ("truncated", good[: len(good) // 3]),
                           ("empty body", b"%PDF-1.7\n%%EOF\n")):
            with self.subTest(case=name):
                with self.assertRaises(WatermarkError):
                    apply_watermark(data, "application/pdf", INFO)

    def test_watermark_is_drawn_on_the_rendered_page(self):
        out = apply_watermark(make_text_pdf(), "application/pdf", INFO)[0]
        marked = decode(out)
        plain = Image.new("RGB", marked.size, "white")
        self.assertGreater(changed_fraction(plain, marked, (0, 0, *marked.size)), 0.01)

    def test_concurrent_renders_all_succeed(self):
        data, results, errors = make_text_pdf(), [], []

        def worker():
            try:
                results.append(apply_watermark(data, "application/pdf", INFO)[0])
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(len(set(results)), 1)

    def test_pdfium_is_only_called_while_the_lock_is_held(self):
        real = pypdfium2.PdfDocument
        seen = []

        def checking(*args, **kwargs):
            seen.append(watermark._PDFIUM_LOCK.locked())
            return real(*args, **kwargs)

        with mock.patch.object(pypdfium2, "PdfDocument", checking):
            apply_watermark(make_pdf(), "application/pdf", INFO)
        self.assertEqual(seen, [True])
        self.assertFalse(watermark._PDFIUM_LOCK.locked())  # and it is released afterwards

    def test_lock_is_released_after_a_failure(self):
        with self.assertRaises(WatermarkError):
            apply_watermark(b"%PDF-1.4\nbroken", "application/pdf", INFO)
        self.assertFalse(watermark._PDFIUM_LOCK.locked())

    def test_interactive_form_drawing_is_switched_off(self):
        real = pypdfium2.PdfPage.render
        calls = []

        def recording(self, *args, **kwargs):
            calls.append(kwargs)
            return real(self, *args, **kwargs)

        with mock.patch.object(pypdfium2.PdfPage, "render", recording):
            apply_watermark(make_pdf(), "application/pdf", INFO)
        self.assertEqual(len(calls), 1)
        self.assertIs(calls[0].get("may_draw_forms"), False)

    def test_missing_renderer_fails_closed(self):
        with mock.patch.dict("sys.modules", {"pypdfium2": None}):
            with self.assertRaises(WatermarkError):
                apply_watermark(make_pdf(), "application/pdf", INFO)


class NoPlaintextOnDiskTests(unittest.TestCase):
    @staticmethod
    def snapshot():
        places = {tempfile.gettempdir(), os.getcwd()}
        return {p: sorted(os.listdir(p)) for p in places}

    def run_cases(self):
        cases = [(make_image("PNG"), "image/png"), (make_image("JPEG"), "image/jpeg")]
        if HAVE_PDFIUM:
            cases.append((make_text_pdf(), "application/pdf"))
        for data, mime in cases:
            apply_watermark(data, mime, INFO)

    def test_no_new_files_in_temp_or_working_directory(self):
        before = self.snapshot()
        self.run_cases()
        self.assertEqual(self.snapshot(), before)

    def test_no_file_is_opened_for_writing_and_no_temp_file_is_created(self):
        real_open = builtins.open

        def guarded(file, mode="r", *args, **kwargs):
            if any(flag in str(mode) for flag in "wax+"):
                raise AssertionError(f"write attempt: {file!r}")
            return real_open(file, mode, *args, **kwargs)

        def forbidden(*args, **kwargs):
            raise AssertionError("temporary file requested")

        with mock.patch.object(builtins, "open", guarded), \
                mock.patch.object(tempfile, "mkstemp", forbidden), \
                mock.patch.object(tempfile, "NamedTemporaryFile", forbidden), \
                mock.patch.object(tempfile, "TemporaryFile", forbidden), \
                mock.patch.object(tempfile, "mkdtemp", forbidden):
            self.run_cases()


class ErrorMessageTests(unittest.TestCase):
    def test_messages_never_echo_user_data(self):
        secret = "Zed-Recipient-PII-12345"
        for call in (
            lambda: apply_watermark(b"junk", "image/png", info(recipient=secret)),
            lambda: apply_watermark(make_image("PNG"), "image/png", info(purpose=5, recipient=secret)),
            lambda: apply_watermark(make_image("PNG"), "image/gif", info(recipient=secret)),
        ):
            with self.assertRaises(WatermarkError) as caught:
                call()
            self.assertNotIn(secret, str(caught.exception))


if __name__ == "__main__":
    unittest.main()