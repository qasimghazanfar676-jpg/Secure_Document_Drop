"""W3-P2-T1: the hidden mark inside apply_watermark (synthetic images and PDFs only)."""

import io
import unittest
from unittest import mock

from PIL import Image, ImageChops

import stego
import watermark
from watermark import WatermarkError, apply_watermark
from tests.test_watermark import HAVE_PDFIUM, INFO, decode, info, make_image, make_text_pdf

EXPECTED_PAYLOAD = '{"v":1,"link":"A7F3C1","recipient":"Test Hostel Lahore"}'


def hidden(png_bytes):
    """The text hidden in the PNG bytes that apply_watermark returned."""
    return stego.extract(decode(png_bytes))


def sources():
    cases = [("PNG", make_image("PNG", size=(640, 400)), "image/png"),
             ("JPEG", make_image("JPEG", size=(640, 400)), "image/jpeg")]
    if HAVE_PDFIUM:
        cases.append(("PDF", make_text_pdf(), "application/pdf"))
    return cases


class HiddenMarkContentTests(unittest.TestCase):
    def test_png_jpeg_and_pdf_sources_all_carry_the_exact_payload(self):
        for label, data, mime in sources():
            with self.subTest(source=label):
                out, out_mime = apply_watermark(data, mime, INFO)
                self.assertEqual(out_mime, "image/png")
                self.assertEqual(hidden(out), EXPECTED_PAYLOAD)

    def test_payload_parses_to_the_link_and_recipient(self):
        out = apply_watermark(make_image("PNG"), "image/png", INFO)[0]
        self.assertEqual(stego.parse_trace_payload(hidden(out)), ("A7F3C1", "Test Hostel Lahore"))

    def test_payload_holds_only_link_and_recipient(self):
        marker_values = {
            "purpose": "Purpose-Marker-Value", "recipient": "Recipient-Marker", "link_public_id": "0F0F0F",
            "viewed_at": "2031-02-03 04:05:06", "ip": "203.0.113.77",
            "token": "TOKEN-MARKER-0123456789", "original_name": "passport_scan.png",
            "password_hash": "$2b$12$marker",
        }
        text = hidden(apply_watermark(make_image("PNG"), "image/png", marker_values)[0])
        self.assertEqual(text, '{"v":1,"link":"0F0F0F","recipient":"Recipient-Marker"}')
        for forbidden in ("Purpose-Marker", "2031", "203.0.113.77", "TOKEN-MARKER", "passport", "$2b$"):
            self.assertNotIn(forbidden, text)

    def test_hidden_value_is_the_raw_stored_recipient_not_the_visible_cleaned_text(self):
        # links.py stores the recipient as typed (stripped). The visible text is NFKC-normalised,
        # the hidden value must stay byte-for-byte equal to the stored value for tracing.
        for recipient in ("\uff28ostel \uff38", "Z\u00fcrich B\u00fcro", "\U0001f600 Smith", "a  b", 'say "hi"'):
            with self.subTest(recipient=recipient):
                out = apply_watermark(make_image("PNG"), "image/png", info(recipient=recipient))[0]
                self.assertEqual(stego.parse_trace_payload(hidden(out)), ("A7F3C1", recipient))

    def test_different_links_and_recipients_give_different_marks(self):
        seen = set()
        for link, recipient in (("A7F3C1", "One"), ("A7F3C2", "One"), ("A7F3C1", "Two")):
            out = apply_watermark(make_image("PNG"), "image/png", info(link_public_id=link, recipient=recipient))[0]
            seen.add(hidden(out))
        self.assertEqual(len(seen), 3)

    def test_mark_does_not_depend_on_viewing_time_or_ip(self):
        first = hidden(apply_watermark(make_image("PNG"), "image/png", INFO)[0])
        second = hidden(apply_watermark(make_image("PNG"), "image/png",
                                        info(viewed_at="2030-01-01 00:00:00", ip="198.51.100.4"))[0])
        self.assertEqual(first, second)

    def test_tiny_and_minimum_size_images_still_carry_the_mark(self):
        for size in ((10, 10), (63, 400), (64, 64), (100, 5)):
            with self.subTest(size=size):
                out = apply_watermark(make_image("PNG", size=size), "image/png", INFO)[0]
                self.assertEqual(hidden(out), EXPECTED_PAYLOAD)

    def test_worst_case_recipient_fits_inside_the_smallest_possible_image(self):
        for recipient in ('"' * 60, "\u5f20" * 60, "\U0001f600" * 60):
            with self.subTest(recipient=recipient[:1]):
                out = apply_watermark(make_image("PNG", size=(64, 64)), "image/png", info(recipient=recipient))[0]
                self.assertEqual(stego.parse_trace_payload(hidden(out)), ("A7F3C1", recipient))

    def test_png_file_round_trips_through_a_lossless_copy(self):
        out = apply_watermark(make_image("PNG"), "image/png", INFO)[0]
        copy = io.BytesIO()
        decode(out).convert("RGBA").save(copy, "PNG")
        self.assertEqual(hidden(copy.getvalue()), EXPECTED_PAYLOAD)


class EmbeddingOrderTests(unittest.TestCase):
    """The mark is written AFTER the visible stamp, and changes nothing but pixel LSBs."""

    def test_output_differs_from_the_visible_only_output_by_lsbs_in_the_first_rows(self):
        data = make_image("PNG", size=(640, 400))
        with mock.patch.object(watermark.stego, "embed", side_effect=lambda image, text: image):
            visible_only = decode(apply_watermark(data, "image/png", INFO)[0]).convert("RGB")
        marked = decode(apply_watermark(data, "image/png", INFO)[0]).convert("RGB")
        self.assertIsNone(stego.extract(visible_only))
        self.assertEqual(stego.extract(marked), EXPECTED_PAYLOAD)

        diff = ImageChops.difference(visible_only, marked)
        self.assertLessEqual(max(high for _, high in diff.getextrema()), 1)       # only LSBs differ
        box = diff.getbbox()
        self.assertIsNotNone(box)
        frame_bits = (4 + 2 + len(EXPECTED_PAYLOAD.encode()) + 4) * 8
        rows = -(-(-(-frame_bits // 3)) // 640)
        self.assertLessEqual(box[3], rows)                                        # nothing below the frame rows

    def test_the_visible_stamp_covers_the_rows_that_carry_the_mark(self):
        # Guards the ordering check above: the visible text must actually reach the top rows,
        # otherwise embedding before stamping would go unnoticed.
        data = make_image("PNG", size=(640, 400))
        with mock.patch.object(watermark.stego, "embed", side_effect=lambda image, text: image):
            visible_only = decode(apply_watermark(data, "image/png", INFO)[0]).convert("RGB")
        plain = decode(data).convert("RGB")
        top = visible_only.crop((0, 0, 640, 4))
        self.assertIsNotNone(ImageChops.difference(top, plain.crop((0, 0, 640, 4))).point(
            lambda v: 255 if v > 8 else 0).getbbox())


class FailureTests(unittest.TestCase):
    def setUp(self):
        self.png = make_image("PNG")

    def test_invalid_hidden_data_is_refused_before_any_rendering(self):
        bad_values = (("link_public_id", "a7f3c1"), ("link_public_id", "A7F3C"), ("link_public_id", "GGGGGG"),
                      ("link_public_id", "A7F3C1\n"), ("recipient", "x" * 61), ("link_public_id", "0" * 7))
        for key, value in bad_values:
            with self.subTest(field=key, value=value[:8]):
                with mock.patch.object(watermark, "_open_image", side_effect=AssertionError("rendered")), \
                        mock.patch.object(watermark, "_stamp", side_effect=AssertionError("stamped")):
                    with self.assertRaisesRegex(WatermarkError, "hidden watermark data is invalid"):
                        apply_watermark(self.png, "image/png", info(**{key: value}))

    def test_an_embedding_failure_raises_and_never_returns_unmarked_output(self):
        secret = "Zed-Recipient-PII-12345"
        with mock.patch.object(watermark.stego, "embed", side_effect=stego.StegoError("boom")):
            with self.assertRaisesRegex(WatermarkError, "could not be embedded") as caught:
                apply_watermark(self.png, "image/png", info(recipient=secret))
        self.assertIsInstance(caught.exception.__cause__, stego.StegoError)
        self.assertNotIn(secret, str(caught.exception))

    def test_an_unexpected_embedding_error_is_also_a_watermark_error(self):
        with mock.patch.object(watermark.stego, "embed", side_effect=RuntimeError("boom")):
            with self.assertRaisesRegex(WatermarkError, "watermark could not be applied"):
                apply_watermark(self.png, "image/png", INFO)

    def test_the_embedded_image_is_what_gets_encoded(self):
        marker = Image.new("RGB", (80, 80), (1, 2, 3))
        with mock.patch.object(watermark.stego, "embed", return_value=marker):
            out = apply_watermark(self.png, "image/png", INFO)[0]
        self.assertEqual(decode(out).size, (80, 80))                              # the embed() result, not the stamp


class RegressionContractTests(unittest.TestCase):
    def test_public_signature_and_return_shape_are_unchanged(self):
        import inspect
        self.assertEqual(list(inspect.signature(apply_watermark).parameters), ["data", "mime", "info"])
        result = apply_watermark(make_image("PNG"), "image/png", INFO)
        self.assertEqual((type(result), len(result), type(result[0]), result[1]), (tuple, 2, bytes, "image/png"))
        self.assertTrue(result[0].startswith(b"\x89PNG\r\n\x1a\n"))

    def test_the_input_bytes_are_never_returned(self):
        data = make_image("PNG")
        self.assertNotEqual(apply_watermark(data, "image/png", INFO)[0], data)


if __name__ == "__main__":
    unittest.main()
