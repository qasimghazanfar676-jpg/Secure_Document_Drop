import io
import os
import unittest
from unittest import mock

from PIL import Image, PngImagePlugin
from werkzeug.datastructures import FileStorage

import validation
from pypdf import PdfWriter
from tests.pdf_samples import make_bomb_pdf, make_objstm_pdf
from validation import MAX_SIZE, validate_upload


def upload(name, data):
    return FileStorage(stream=io.BytesIO(data), filename=name)


def png_bytes(size=(40, 30), mode="RGB", color="red", exif=None, pnginfo=None):
    buf = io.BytesIO()
    kwargs = {}
    if exif is not None:
        kwargs["exif"] = exif.tobytes()
    if pnginfo is not None:
        kwargs["pnginfo"] = pnginfo
    Image.new(mode, size, color).save(buf, "PNG", **kwargs)
    return buf.getvalue()


def jpg_bytes(size=(40, 30), exif=None, icc_profile=None):
    buf = io.BytesIO()
    kwargs = {"exif": exif.tobytes()} if exif is not None else {}
    if icc_profile is not None:
        kwargs["icc_profile"] = icc_profile
    Image.new("RGB", size, "blue").save(buf, "JPEG", **kwargs)
    return buf.getvalue()


def make_pdf(catalog_extra=b""):
    """Build a small valid PDF with a correct xref table."""
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R " + catalog_extra + b">>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for i, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % i + body + b"\nendobj\n"
    xref_pos = len(out)
    out += b"xref\n0 %d\n" % (len(objects) + 1)
    out += b"0000000000 65535 f \n"
    for off in offsets:
        out += b"%010d 00000 n \n" % off
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\n" % (len(objects) + 1)
    out += b"startxref\n%d\n%%%%EOF\n" % xref_pos
    return bytes(out)


def pillow_pdf():
    """A real PDF written by an independent generator (Pillow)."""
    buf = io.BytesIO()
    Image.new("RGB", (60, 60), "white").save(buf, "PDF")
    return buf.getvalue()


class ValidUploads(unittest.TestCase):
    def test_valid_png(self):
        data = png_bytes()
        ok, ext, clean = validate_upload(upload("scan.png", data))
        self.assertTrue(ok)
        self.assertEqual(ext, "png")
        with Image.open(io.BytesIO(clean)) as image:
            self.assertEqual(image.format, "PNG")
            self.assertEqual(image.size, (40, 30))
            self.assertEqual(image.getpixel((0, 0)), (255, 0, 0))

    def test_valid_jpg(self):
        data = jpg_bytes()
        ok, ext, clean = validate_upload(upload("photo.jpg", data))
        self.assertTrue(ok)
        self.assertEqual(ext, "jpg")
        with Image.open(io.BytesIO(clean)) as image:
            self.assertEqual(image.format, "JPEG")
            self.assertEqual(image.size, (40, 30))
            self.assertFalse(image.getexif())

    def test_jpeg_extension_normalised_to_jpg(self):
        ok, ext, _ = validate_upload(upload("photo.jpeg", jpg_bytes()))
        self.assertTrue(ok)
        self.assertEqual(ext, "jpg")

    def test_uppercase_extension(self):
        ok, ext, _ = validate_upload(upload("SCAN.PNG", png_bytes()))
        self.assertTrue(ok)
        self.assertEqual(ext, "png")

    def test_png_is_reencoded_without_metadata_and_with_exif_orientation(self):
        exif = Image.Exif()
        exif[0x0112] = 6
        metadata = PngImagePlugin.PngInfo()
        metadata.add_text("Comment", "SYNTHETIC-PRIVATE-METADATA")
        original = png_bytes((40, 30), exif=exif, pnginfo=metadata)

        ok, ext, clean = validate_upload(upload("oriented.png", original))

        self.assertTrue(ok)
        self.assertEqual(ext, "png")
        self.assertNotIn(b"SYNTHETIC-PRIVATE-METADATA", clean)
        with Image.open(io.BytesIO(clean)) as image:
            self.assertEqual(image.format, "PNG")
            self.assertEqual(image.size, (30, 40))
            self.assertFalse(image.getexif())
            self.assertNotIn("Comment", image.info)

    def test_jpeg_is_reencoded_without_metadata_and_with_exif_orientation(self):
        exif = Image.Exif()
        exif[0x0112] = 6
        exif[0x010E] = "SYNTHETIC-PRIVATE-METADATA"
        original = jpg_bytes(
            (40, 30),
            exif=exif,
            icc_profile=b"SYNTHETIC-ICC-PROFILE",
        )

        ok, ext, clean = validate_upload(upload("oriented.jpg", original))

        self.assertTrue(ok)
        self.assertEqual(ext, "jpg")
        self.assertNotIn(b"SYNTHETIC-PRIVATE-METADATA", clean)
        with Image.open(io.BytesIO(clean)) as image:
            self.assertEqual(image.format, "JPEG")
            self.assertEqual(image.size, (30, 40))
            self.assertFalse(image.getexif())
            self.assertNotIn("exif", image.info)
            self.assertNotIn("icc_profile", image.info)

    def test_reencoded_image_output_cannot_exceed_5_mib(self):
        pixels = os.urandom(2500 * 2500 * 3)
        image = Image.frombytes("RGB", (2500, 2500), pixels)
        source = io.BytesIO()
        image.save(source, "JPEG", quality=80, optimize=True)
        original = source.getvalue()
        self.assertLess(len(original), MAX_SIZE)

        ok, error, clean = validate_upload(upload("large-output.jpg", original))

        self.assertFalse(ok)
        self.assertIn("too large", error.lower())
        self.assertIsNone(clean)

    def test_valid_handbuilt_pdf(self):
        data = make_pdf()
        self.assertEqual(validate_upload(upload("doc.pdf", data)), (True, "pdf", data))

    def test_valid_real_world_pdf(self):
        data = pillow_pdf()
        self.assertEqual(validate_upload(upload("real.pdf", data)), (True, "pdf", data))


class RejectedUploads(unittest.TestCase):
    def rejected(self, name, data):
        ok, error, out = validate_upload(upload(name, data))
        self.assertFalse(ok, f"{name} should be rejected")
        self.assertIsInstance(error, str)
        self.assertIsNone(out)
        return error

    def test_max_size_constant_is_5mb(self):
        self.assertEqual(MAX_SIZE, 5 * 1024 * 1024)

    def test_oversized_file(self):
        self.rejected("big.pdf", b"%PDF-1.4\n" + b"0" * MAX_SIZE)

    def test_oversized_png(self):
        self.rejected("big.png", png_bytes() + b"\x00" * MAX_SIZE)

    def test_empty_file(self):
        self.rejected("empty.png", b"")

    def test_no_filename(self):
        self.rejected("", png_bytes())

    def test_no_file_object(self):
        ok, error, data = validate_upload(None)
        self.assertEqual((ok, data), (False, None))

    def test_fake_exe_named_jpg(self):
        self.rejected("evil.jpg", b"MZ\x90\x00 fake program")

    def test_path_traversal_names(self):
        self.rejected("../../app.py", b"print('hacked')")
        self.rejected("..\\..\\evil.png", png_bytes())
        self.rejected("../../x.png", png_bytes())

    def test_disallowed_extensions(self):
        for name in ("run.exe", "page.html", "shell.php", "noext", "archive.zip"):
            self.rejected(name, png_bytes())

    def test_script_named_pdf(self):
        self.rejected("note.pdf", b"<script>alert(1)</script>")

    def test_png_content_named_jpg(self):
        self.rejected("mismatch.jpg", png_bytes())

    def test_pdf_content_named_png(self):
        self.rejected("mismatch.png", make_pdf())

    def test_magic_bytes_only_png(self):
        self.rejected("fake.png", b"\x89PNG\r\n\x1a\n" + b"junk" * 50)

    def test_corrupted_png(self):
        data = bytearray(png_bytes((100, 100)))
        data[len(data) // 2] ^= 0xFF
        self.rejected("bad.png", bytes(data))

    def test_truncated_png(self):
        data = png_bytes((100, 100))
        self.rejected("cut.png", data[: len(data) // 2])

    def test_truncated_jpg(self):
        data = jpg_bytes((200, 200))
        self.rejected("cut.jpg", data[: len(data) // 2])

    def test_image_pixel_limit(self):
        # 1-bit 6000 x 6000 = 36 MP: tiny file, huge memory if decoded.
        data = png_bytes((6000, 6000), mode="1", color=0)
        self.assertLess(len(data), MAX_SIZE)
        self.assertIn("pixel", self.rejected("bomb.png", data).lower())

    def test_image_dimension_limit(self):
        data = png_bytes((10_001, 1), mode="1", color=0)
        self.assertIn("dimension", self.rejected("wide.png", data).lower())

    def test_pdf_header_only(self):
        self.rejected("fake.pdf", b"%PDF-1.4\nthis is not a pdf")

    def test_pdf_truncated(self):
        data = make_pdf()
        self.rejected("cut.pdf", data[: len(data) - 40])

    def test_pdf_missing_eof(self):
        data = make_pdf().replace(b"%%EOF", b"")
        self.rejected("noeof.pdf", data)

    def test_pdf_bad_startxref_offset(self):
        data = make_pdf()
        pos = data.rindex(b"startxref\n") + len(b"startxref\n")
        broken = data[:pos] + b"7" + data[pos + 1:]
        self.rejected("badxref.pdf", broken)

    def test_pdf_xref_entry_points_to_wrong_object(self):
        data = make_pdf()
        broken = data.replace(b"2 0 obj", b"9 0 obj", 1)
        self.rejected("wrongobj.pdf", broken)

    def test_pdf_missing_trailer_root(self):
        data = make_pdf().replace(b"/Root 1 0 R", b"/Rxxt 1 0 R")
        self.rejected("noroot.pdf", data)

    def test_pdf_javascript_rejected(self):
        self.rejected("js.pdf", make_pdf(b"/OpenAction << /S /JavaScript /JS (app.alert(1)) >> "))

    def test_pdf_obfuscated_javascript_rejected(self):
        self.rejected("js2.pdf", make_pdf(b"/AA << /S /J#61vaScript >> "))

    def test_pdf_launch_and_embedded_file_rejected(self):
        self.rejected("launch.pdf", make_pdf(b"/OpenAction << /S /Launch >> "))
        self.rejected("embed.pdf", make_pdf(b"/Names << /EmbeddedFiles 9 0 R /Type /EmbeddedFile >> "))


def pypdf_pdf(pages=1, **encrypt):
    writer = PdfWriter()
    for _ in range(pages):
        writer.add_blank_page(100, 100)
    if encrypt:
        writer.encrypt(**encrypt)
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


class PdfParserTests(unittest.TestCase):
    """PDF checks that rely on real parsing (pypdf), including compressed objects."""

    def result(self, data, name="doc.pdf"):
        return validate_upload(upload(name, data))

    def assertRejected(self, data, contains=None):
        ok, error, out = self.result(data)
        self.assertFalse(ok)
        self.assertIsNone(out)
        if contains:
            self.assertIn(contains.lower(), error.lower())

    # --- accepted ---------------------------------------------------------
    def test_valid_compressed_object_stream_pdf(self):
        data = make_objstm_pdf()
        self.assertEqual(self.result(data), (True, "pdf", data))

    def test_valid_pdf_written_by_pypdf(self):
        data = pypdf_pdf(pages=3)
        self.assertEqual(self.result(data), (True, "pdf", data))

    def test_empty_password_encrypted_pdf_can_be_inspected(self):
        data = pypdf_pdf(user_password="", owner_password="owner")
        self.assertTrue(self.result(data)[0])

    # --- unsafe content hidden in compressed objects ------------------------
    def test_javascript_inside_compressed_object_stream(self):
        data = make_objstm_pdf(js=True)
        # Proves why a byte scan is not enough: the keyword is not in the file.
        self.assertNotIn(b"JavaScript", data)
        self.assertRejected(data, "active content")

    def test_launch_action_inside_compressed_object_stream(self):
        data = make_objstm_pdf(launch=True)
        self.assertNotIn(b"Launch", data)
        self.assertRejected(data, "active content")

    def test_embedded_file_inside_compressed_object_stream(self):
        data = make_objstm_pdf(embedded=True)
        self.assertNotIn(b"EmbeddedFile", data)
        self.assertRejected(data, "active content")

    # --- unsafe content in plain objects ------------------------------------
    def test_embedded_attachment_rejected(self):
        writer = PdfWriter()
        writer.add_blank_page(100, 100)
        writer.add_attachment("secret.txt", b"hello")
        buf = io.BytesIO()
        writer.write(buf)
        self.assertRejected(buf.getvalue(), "active content")

    def test_other_dangerous_actions_rejected(self):
        for action in (b"/GoToR /F (other.pdf)", b"/SubmitForm /F (http://x)",
                       b"/ImportData /F (x.fdf)", b"/Launch /F (cmd.exe)"):
            data = make_pdf(b"/OpenAction << /S " + action + b" >> ")
            self.assertRejected(data, "active content")

    # --- password protected / malformed ------------------------------------
    def test_password_protected_pdf_rejected(self):
        data = pypdf_pdf(user_password="secret", owner_password="owner")
        self.assertRejected(data, "password")

    def test_garbage_after_header_rejected(self):
        self.assertRejected(b"%PDF-1.7\n" + os.urandom(300))

    def test_header_with_bad_version_rejected(self):
        self.assertRejected(make_pdf().replace(b"%PDF-1.4", b"%PDF-9.9", 1))

    # --- resource limits ----------------------------------------------------
    def test_page_limit(self):
        self.assertTrue(self.result(pypdf_pdf(pages=validation.MAX_PDF_PAGES))[0])
        self.assertRejected(pypdf_pdf(pages=validation.MAX_PDF_PAGES + 1), "too many pages")

    def test_object_limit(self):
        with mock.patch.object(validation, "MAX_PDF_OBJECTS", 2):
            self.assertRejected(pypdf_pdf(pages=3))

    def test_deeply_nested_objects_rejected(self):
        for depth in (validation.MAX_PDF_DEPTH + 20, 5000):
            data = make_pdf(b"/X " + b"[" * depth + b"]" * depth + b" ")
            self.assertRejected(data)

    def test_decompression_bomb_rejected(self):
        data = make_bomb_pdf(validation.MAX_PDF_INFLATED + 8 * 1024 * 1024)
        self.assertLess(len(data), 200 * 1024)         # tiny upload...
        self.assertRejected(data)                       # ...refused, not inflated

    def test_time_budget(self):
        with mock.patch.object(validation, "MAX_PDF_SECONDS", -1):
            self.assertRejected(make_objstm_pdf(), "too complex")

    def test_pdf_limits_do_not_change_pypdf_globals(self):
        from pypdf import get_configuration
        before = get_configuration().zlib_maximum_output_length
        self.result(make_objstm_pdf())
        self.assertEqual(get_configuration().zlib_maximum_output_length, before)


if __name__ == "__main__":
    unittest.main()
